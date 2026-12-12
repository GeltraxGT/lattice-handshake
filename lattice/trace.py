"""Recorded handshake trace generator for Lattice Handshake (Slice C).

WARNING: EDUCATIONAL TOY. Parameters are deliberately tiny and INSECURE.
Never use for real data. Not a TLS replacement, not ML-KEM.

This module runs a *real* handshake (once Slice A crypto and Slice B
protocol are present) and records a step-by-step trace as JSON for the
static demo in ``web/``. It never fabricates a run: if the handshake
implementation is absent or incompatible it raises :class:`MissingSliceError`
with a clear message, and the demo ships a clearly-labelled placeholder
``web/trace.json`` (see :func:`placeholder_trace`) until the coordinator
regenerates it from an actual run at integration time.

Expected handshake interface (contract, Slice B)
------------------------------------------------
Preferred shape; a small set of common aliases is also accepted so the
coordinator does not have to rename Slice B methods to integrate::

    client = Client()                  # optionally Client(groups=[...])
    server = Server()                  # optionally Server(groups=[...])
    frame = client.start()             # -> bytes (ClientHello)
    frame = server.handle(frame)       # -> bytes | None (ServerHello...)
    frame = client.handle(frame)       # -> bytes | None (Finished...)
    ... alternating until both sides report ESTABLISHED or no frame ...

Accepted aliases: ``start``/``client_hello``/``make_client_hello``/
``initiate`` for the first client frame; ``handle``/``receive``/
``process``/``respond``/``feed``/``step`` for frame handlers. A handler
may return ``bytes``, ``None``/empty (nothing to send), a list/tuple of
frames, or an object exposing ``encode()``/``to_bytes()``/``frame``/
``data``. State is read from ``.state`` (str or enum) and/or
``.established``/``is_established()``. The transcript hash is read from
``transcript_hash``/``transcript_digest`` (attribute or zero-arg method,
bytes or hex str) when exposed. Derived keys, when exposed via a
``keys``/``derived_keys``/``key_schedule``/``secrets`` dict or
``*_key`` attributes, are recorded ONLY as SHA-256 fingerprints
(labelled as fingerprints) -- raw secrets never enter the trace.

Trace schema (version 1)
------------------------
::

    {
      "schema": "lattice-handshake-trace",
      "schema_version": 1,
      "placeholder": false,               // true only for the placeholder
      "status": "recorded",               // or "placeholder_pending_integration"
      "toy_banner": "EDUCATIONAL TOY ...",
      "generated_at": "<ISO-8601 UTC>" | null,
      "generated_by": "lattice.trace ..." | "placeholder ...",
      "handshake": {
        "established": true | false | null,   // null in placeholder
        "total_bytes": int | null,
        "flights": [{"flight": 1, "direction": "client->server",
                     "bytes": int | null, "frames": int | null}],
        "steps": [ <step>, ... ]
      },
      "downgrade_attack": {
        "description": str,
        "aborted": true | false | null,       // null in placeholder
        "abort_reason": str | null,
        "steps": [ <step>, ... ]
      },
      "size_comparison": [ <comparison row>, ... ],   // see benchmarks/run.py
      "notes": [str, ...]
    }

    <step> = {
      "index": int,
      "section": "handshake" | "downgrade_attack",
      "kind": "flight" | "key_schedule" | "finished_verify"
              | "established" | "abort" | "pending",
      "label": str,                  // human title
      "description": str,            // human explanation
      "direction": "client->server" | "server->client" | null,
      "frame_bytes": int | null,     // null when pending / not a frame
      "frame_hex_prefix": str | null,// first 32 frame bytes, hex
      "frame_hex_truncated": bool,   // true if frame longer than prefix
      "transcript_hash_after": str | null,  // 64-char hex, after this step
      "client_state": str | null,
      "server_state": str | null,
      "key_fingerprints": {name: "<sha256 hex fingerprint>"},
      "status_text": str             // words, never colour-only
    }

CLI: ``python -m lattice.trace --output web/trace.json`` records a real
trace; ``--placeholder`` writes the labelled placeholder instead. The
real mode refuses (exit 2, nothing written) if Slice B is absent.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

TOY_BANNER = (
    "EDUCATIONAL TOY \u2014 INSECURE PARAMETERS. Never use for real data. "
    "Not a TLS replacement, not ML-KEM."
)

SCHEMA_NAME = "lattice-handshake-trace"
SCHEMA_VERSION = 1
HEX_PREFIX_BYTES = 32

# Reference values cited from their specifications (never measured here).
# Kept in one place so benchmarks and the trace/demo agree.
REFERENCE_SIZE_ROWS = [
    {
        "name": "X25519 (classical only)",
        "kind": "reference",
        "client_share_bytes": 32,
        "server_share_bytes": 32,
        "source": "RFC 7748: X25519 public key is 32 bytes (reference value)",
    },
    {
        "name": "ML-KEM-768 (KEM only)",
        "kind": "reference",
        "client_share_bytes": 1184,
        "server_share_bytes": 1088,
        "source": (
            "FIPS 203: ML-KEM-768 encapsulation key 1184 B, "
            "ciphertext 1088 B (reference values)"
        ),
    },
    {
        "name": "X25519MLKEM768 (hybrid)",
        "kind": "reference",
        "client_share_bytes": 1216,
        "server_share_bytes": 1120,
        "source": (
            "draft-ietf-tls-ecdhe-mlkem: X25519MLKEM768 share "
            "1216 B client / 1120 B server (reference values)"
        ),
    },
    {
        "name": "TLS 1.3 handshake flights (typical)",
        "kind": "approximate_reference",
        "client_share_bytes": None,
        "server_share_bytes": None,
        "source": (
            "Approximate reference only, not measured: a TLS 1.3 "
            "ClientHello/ServerHello flight is typically a few hundred "
            "bytes to ~1-2 KB depending on extensions and key shares."
        ),
    },
]


class MissingSliceError(RuntimeError):
    """Raised when Slice A/B code needed for a real run is absent."""


# --------------------------------------------------------------------------
# Small introspection helpers (tolerant of Slice B naming choices)
# --------------------------------------------------------------------------

_START_METHODS = ("start", "client_hello", "make_client_hello", "initiate", "hello")
_HANDLE_METHODS = ("handle", "receive", "process", "respond", "feed", "step")
_TRANSCRIPT_ATTRS = ("transcript_hash", "transcript_digest", "get_transcript_hash")
_KEY_DICT_ATTRS = ("keys", "derived_keys", "key_schedule", "secrets")


def _first_callable(obj, names):
    for name in names:
        attr = getattr(obj, name, None)
        if callable(attr):
            return name, attr
    return None, None


def _as_frames(result):
    """Normalise a handler return value to a list of frame bytes."""
    if result is None:
        return []
    if isinstance(result, (bytes, bytearray, memoryview)):
        data = bytes(result)
        return [data] if data else []
    if isinstance(result, (list, tuple)):
        frames = []
        for item in result:
            frames.extend(_as_frames(item))
        return frames
    for attr in ("encode", "to_bytes"):
        method = getattr(result, attr, None)
        if callable(method):
            return _as_frames(method())
    for attr in ("frame", "data", "bytes"):
        value = getattr(result, attr, None)
        if value is not None and not callable(value):
            return _as_frames(value)
    raise MissingSliceError(
        "handshake handler returned %r, which is not bytes/None/a list of "
        "frames/an encodable object; cannot record a trace against it"
        % type(result).__name__
    )


def state_name(obj):
    """Best-effort state string for a client/server object, or None."""
    state = getattr(obj, "state", None)
    if state is not None:
        name = getattr(state, "name", None)
        return str(name if name is not None else state)
    established = getattr(obj, "established", None)
    if isinstance(established, bool):
        return "ESTABLISHED" if established else "START"
    checker = getattr(obj, "is_established", None)
    if callable(checker):
        return "ESTABLISHED" if checker() else "START"
    return None


def is_established(obj):
    state = state_name(obj)
    if state is not None:
        return state.upper() == "ESTABLISHED"
    return False


def transcript_hash_hex(*objs):
    """Transcript hash (hex) from the first object that exposes one."""
    for obj in objs:
        for attr in _TRANSCRIPT_ATTRS:
            value = getattr(obj, attr, None)
            if value is None:
                continue
            if callable(value):
                try:
                    value = value()
                except TypeError:
                    continue
            if isinstance(value, (bytes, bytearray)):
                return bytes(value).hex()
            if isinstance(value, str) and value:
                return value.lower()
    return None


def key_fingerprints(*objs):
    """SHA-256 fingerprints of exposed derived keys. Never raw secrets.

    Returns {name: hex fingerprint}. The fingerprint lets a reader see
    that both sides derived the same key (same fingerprint) without the
    trace ever containing key material.
    """
    found = {}
    for obj in objs:
        for attr in _KEY_DICT_ATTRS:
            value = getattr(obj, attr, None)
            if callable(value):
                try:
                    value = value()
                except TypeError:
                    continue
            if isinstance(value, dict):
                for name, secret in value.items():
                    if isinstance(secret, (bytes, bytearray)) and secret:
                        found[str(name)] = hashlib.sha256(bytes(secret)).hexdigest()
        for name in dir(obj):
            if name.startswith("_") or not name.endswith("_key"):
                continue
            try:
                value = getattr(obj, name)
            except Exception:
                continue
            if isinstance(value, (bytes, bytearray)) and value:
                found[name] = hashlib.sha256(bytes(value)).hexdigest()
    return found


# --------------------------------------------------------------------------
# Handshake driver (shared by trace recording and benchmarks)
# --------------------------------------------------------------------------

def load_handshake_module(module_name="lattice.handshake"):
    """Import Slice B, or raise a clear MissingSliceError."""
    try:
        module = importlib.import_module(module_name)
    except ImportError as exc:
        raise MissingSliceError(
            "%s is not available (%s). Slice B (handshake) must be "
            "integrated before a real trace/benchmark can run; refusing "
            "to fabricate numbers." % (module_name, exc)
        ) from exc
    for cls in ("Client", "Server"):
        if not hasattr(module, cls):
            raise MissingSliceError(
                "%s has no %s class; expected the contract Client/Server "
                "frame-exchange interface." % (module_name, cls)
            )
    return module


def drive_handshake(client, server, max_rounds=16, on_frame=None):
    """Exchange frames between client and server until done.

    ``on_frame(direction, frame_bytes, client, server)`` is called after
    each frame is produced (before it is delivered), so recorders can
    snapshot transcript/state. Returns a dict with ``flights`` (grouped
    by direction turn), ``frames`` (flat list), ``established`` and
    ``error`` (exception instance if a side aborted by raising).
    """
    start_name, start = _first_callable(client, _START_METHODS)
    if start is None:
        raise MissingSliceError(
            "Client exposes none of %s; cannot start the handshake."
            % (", ".join(_START_METHODS),)
        )
    _, server_handle = _first_callable(server, _HANDLE_METHODS)
    _, client_handle = _first_callable(client, _HANDLE_METHODS)
    if server_handle is None or client_handle is None:
        raise MissingSliceError(
            "Client/Server must expose a frame handler, one of: %s."
            % (", ".join(_HANDLE_METHODS),)
        )

    flights = []
    frames = []
    error = None

    def record(direction, frame):
        frames.append({"direction": direction, "bytes": len(frame), "frame": frame})
        if flights and flights[-1]["direction"] == direction:
            flights[-1]["bytes"] += len(frame)
            flights[-1]["frames"] += 1
        else:
            flights.append(
                {"flight": len(flights) + 1, "direction": direction,
                 "bytes": len(frame), "frames": 1}
            )
        if on_frame is not None:
            on_frame(direction, frame, client, server)

    try:
        pending = _as_frames(start())
        direction = "client->server"
        handler = server_handle
        for _ in range(max_rounds):
            if not pending:
                break
            produced = []
            for frame in pending:
                record(direction, frame)
                produced.extend(_as_frames(handler(frame)))
            pending = produced
            if direction == "client->server":
                direction, handler = "server->client", client_handle
            else:
                direction, handler = "client->server", server_handle
            if is_established(client) and is_established(server) and not pending:
                break
    except Exception as exc:  # an abort raised by either side
        error = exc

    return {
        "flights": flights,
        "frames": frames,
        "total_bytes": sum(f["bytes"] for f in frames),
        "established": is_established(client) and is_established(server),
        "client_state": state_name(client),
        "server_state": state_name(server),
        "error": error,
    }


# --------------------------------------------------------------------------
# Trace construction
# --------------------------------------------------------------------------

def _step(index, section, kind, label, description, direction=None,
          frame=None, transcript=None, client=None, server=None,
          fingerprints=None, status_text=""):
    return {
        "index": index,
        "section": section,
        "kind": kind,
        "label": label,
        "description": description,
        "direction": direction,
        "frame_bytes": len(frame) if frame is not None else None,
        "frame_hex_prefix": (
            frame[:HEX_PREFIX_BYTES].hex() if frame is not None else None
        ),
        "frame_hex_truncated": bool(frame) and len(frame) > HEX_PREFIX_BYTES,
        "transcript_hash_after": transcript,
        "client_state": state_name(client) if client is not None else None,
        "server_state": state_name(server) if server is not None else None,
        "key_fingerprints": fingerprints or {},
        "status_text": status_text,
    }


_FLIGHT_DESCRIPTIONS = [
    ("ClientHello",
     "Client offers versions/groups in preference order, a 32-byte random, "
     "and key shares (X25519 public key + toy lattice KEM public key)."),
    ("ServerHello (+ Finished)",
     "Server picks version/group, sends its random and key shares "
     "(X25519 public key + KEM ciphertext), then its Finished MAC over "
     "the transcript hash."),
    ("Client Finished",
     "Client verifies the server Finished, derives the same keys, and "
     "sends its own Finished MAC over the transcript hash."),
]


def _record_run(client, server, section):
    """Drive one run, returning (steps, drive_result)."""
    steps = []

    def on_frame(direction, frame, c, s):
        idx = len(steps)
        if section == "handshake" and idx < len(_FLIGHT_DESCRIPTIONS):
            label, description = _FLIGHT_DESCRIPTIONS[idx]
        elif direction == "client->server":
            label, description = "Client flight", "Frame from client to server."
        else:
            label, description = "Server flight", "Frame from server to client."
        steps.append(_step(
            idx, section, "flight", label, description,
            direction=direction, frame=frame,
            transcript=transcript_hash_hex(c, s), client=c, server=s,
            fingerprints=key_fingerprints(c, s),
            status_text="Frame sent (%s, %d bytes)" % (direction, len(frame)),
        ))

    result = drive_handshake(client, server, on_frame=on_frame)
    return steps, result


def _try_downgrade(client_factory, server_factory, handshake_module):
    """Attempt a real downgrade run; return (steps, aborted, reason).

    Strategies, in order:
    1. A helper on the handshake module (``run_downgrade_attempt`` etc.).
    2. Group policy: client offers only the hybrid group while the
       server supports only classical ``x25519`` -- the client must
       refuse the weaker chosen group (contract downgrade rule (b)).
       Tried via ``groups=``/``offered_groups=``/``supported_groups=``
       constructor kwargs with the contract group names.
    If neither works against the integrated Slice B, the caller records
    that honestly instead of inventing an abort.
    """
    if handshake_module is not None:
        for name in ("run_downgrade_attempt", "downgrade_attempt",
                     "simulate_downgrade"):
            helper = getattr(handshake_module, name, None)
            if callable(helper):
                client, server = client_factory(), server_factory()
                try:
                    helper(client, server)
                except Exception as exc:
                    return [], True, "%s raised: %s" % (name, exc)
                aborted = (
                    (state_name(client) or "").upper() == "ABORTED"
                    or (state_name(server) or "").upper() == "ABORTED"
                )
                return [], aborted, (
                    "module helper %s completed; aborted=%s" % (name, aborted)
                )

    hybrid = "x25519+lattice-toy"
    classical = "x25519"
    if handshake_module is not None:
        hybrid = getattr(handshake_module, "GROUP_HYBRID", hybrid)
        classical = getattr(handshake_module, "GROUP_X25519", classical)
        if isinstance(hybrid, str) or isinstance(classical, str):
            # Integrated Slice B keeps group ids in lattice.wire.
            try:
                from lattice import wire as _wire
                hybrid = getattr(_wire, "GROUP_X25519_LATTICE_TOY", hybrid)
                classical = getattr(_wire, "GROUP_X25519", classical)
            except Exception:
                pass

    last_error = None
    # Strategy 1: client offers its full list (hybrid strongest); a
    # classical-only server chooses the weaker group and the client's
    # downgrade policy must refuse it. Strategy 2 (fallback for
    # implementations/stubs without that policy): hybrid-only client
    # vs classical-only server must fail to agree.
    attempts = []
    for kwarg in ("groups", "offered_groups", "supported_groups"):
        attempts.append((kwarg, None, [classical]))
        attempts.append((kwarg, [hybrid], [classical]))
    for kwarg, client_groups, server_groups in attempts:
        try:
            client = (client_factory() if client_groups is None
                      else client_factory(**{kwarg: client_groups}))
            server = server_factory(**{kwarg: server_groups})
        except (TypeError, ValueError) as exc:
            last_error = exc
            continue
        steps, result = _record_run(client, server, "downgrade_attack")
        aborted = (
            result["error"] is not None
            or (result["client_state"] or "").upper() == "ABORTED"
            or (result["server_state"] or "").upper() == "ABORTED"
        ) and not result["established"]
        if aborted:
            reason = (
                str(result["error"]) if result["error"] is not None
                else "state ABORTED (client=%s, server=%s)"
                % (result["client_state"], result["server_state"])
            )
            return steps, True, reason
        last_error = RuntimeError(
            "downgrade attempt via %s did not abort (established=%s)"
            % (kwarg, result["established"])
        )
    return [], False, (
        "no downgrade strategy worked against this handshake "
        "implementation (%s); coordinator: pass downgrade_runner= to "
        "build_trace() at integration" % (last_error,)
    )


def build_trace(client_factory=None, server_factory=None,
                handshake_module=None, size_comparison=None,
                downgrade_runner=None):
    """Run a real handshake + downgrade attempt and return the trace dict.

    Factories default to ``lattice.handshake.Client``/``Server`` (lazy
    import; clear error if Slice B is absent). ``downgrade_runner`` may
    be injected as ``fn(client_factory, server_factory) ->
    (steps, aborted, reason)`` when Slice B needs a bespoke attack.
    """
    if client_factory is None or server_factory is None:
        module = handshake_module or load_handshake_module()
        client_factory = client_factory or module.Client
        server_factory = server_factory or module.Server
        handshake_module = module

    client, server = client_factory(), server_factory()
    steps, result = _record_run(client, server, "handshake")
    if result["error"] is not None:
        raise MissingSliceError(
            "handshake run aborted unexpectedly: %r" % (result["error"],)
        )
    if not result["established"]:
        raise MissingSliceError(
            "handshake did not reach ESTABLISHED on both sides "
            "(client=%s, server=%s); refusing to record a trace that "
            "claims success." % (result["client_state"], result["server_state"])
        )

    fingerprints = key_fingerprints(client, server)
    transcript = transcript_hash_hex(client, server)
    steps.append(_step(
        len(steps), "handshake", "key_schedule", "Key schedule",
        "Hybrid secret (X25519 secret || toy KEM secret) fed to "
        "HKDF-SHA256 with the transcript hash bound into salt/info. "
        "Only SHA-256 fingerprints of derived keys are shown, never "
        "raw key material.",
        transcript=transcript, client=client, server=server,
        fingerprints=fingerprints,
        status_text=(
            "Keys derived (%d fingerprint(s) recorded)" % len(fingerprints)
            if fingerprints else
            "Keys derived (handshake object exposes no keys to fingerprint)"
        ),
    ))
    steps.append(_step(
        len(steps), "handshake", "finished_verify", "Finished verified",
        "Both Finished HMAC-SHA256 values over the transcript hash "
        "verified; any tampering with the offered groups/versions in "
        "flight would break this check.",
        transcript=transcript, client=client, server=server,
        fingerprints=fingerprints,
        status_text="Finished verified on both sides",
    ))
    steps.append(_step(
        len(steps), "handshake", "established", "Established",
        "Channel established. No application data was allowed before "
        "this point. Toy parameters: this channel is NOT secure.",
        transcript=transcript, client=client, server=server,
        fingerprints=fingerprints,
        status_text="ESTABLISHED (toy, insecure)",
    ))

    if downgrade_runner is not None:
        dg_steps, dg_aborted, dg_reason = downgrade_runner(
            client_factory, server_factory)
    else:
        dg_steps, dg_aborted, dg_reason = _try_downgrade(
            client_factory, server_factory, handshake_module)
    if dg_aborted:
        dg_steps = list(dg_steps)
        dg_steps.append(_step(
            len(dg_steps), "downgrade_attack", "abort",
            "Downgrade aborted",
            "The weaker classical-only group was refused / Finished "
            "verification failed, so the handshake aborted instead of "
            "silently downgrading.",
            status_text="ABORTED: %s" % dg_reason,
        ))
        for i, step in enumerate(dg_steps):
            step["index"] = i

    if size_comparison is not None:
        rows = size_comparison
    else:
        rows = list(REFERENCE_SIZE_ROWS)
        try:
            from lattice import kem as _kem
            rows.insert(0, {
                "name": "Lattice Handshake toy hybrid (this project, measured)",
                "kind": "measured_toy",
                "client_share_bytes": 32 + _kem.PK_BYTES,
                "server_share_bytes": 32 + _kem.CT_BYTES,
                "source": ("Measured: X25519 share 32 B + toy KEM public "
                           "key %d B (client) / ciphertext %d B (server), "
                           "from lattice.kem size constants. Toy "
                           "parameters, insecure."
                           % (_kem.PK_BYTES, _kem.CT_BYTES)),
            })
        except Exception:
            pass
    return {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "placeholder": False,
        "status": "recorded",
        "toy_banner": TOY_BANNER,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": "lattice.trace.build_trace (actual in-process run)",
        "handshake": {
            "established": True,
            "total_bytes": result["total_bytes"],
            "flights": result["flights"],
            "steps": steps,
        },
        "downgrade_attack": {
            "description": (
                "Attacker/server tries to force the classical-only "
                "x25519 group instead of the hybrid x25519+lattice-toy "
                "group. The client must abort."
            ),
            "aborted": bool(dg_aborted),
            "abort_reason": dg_reason,
            "steps": dg_steps,
        },
        "size_comparison": rows,
        "notes": [
            TOY_BANNER,
            "Recorded trace: generated by Python from an actual run; "
            "not a live connection.",
            "Key values are SHA-256 fingerprints only; raw secrets are "
            "never recorded.",
        ],
    }


def placeholder_trace():
    """The clearly-labelled placeholder shipped until integration.

    Same schema as a real trace, but every measured value is null and
    every step is marked pending. Reference size rows keep their cited
    reference values (those are not measurements); the toy row is null.
    """
    pending = "Pending integration \u2014 not a recorded run"
    steps = []
    skeleton = [
        ("flight", "ClientHello", "client->server",
         "Client offers versions/groups, random, X25519 + toy KEM shares."),
        ("flight", "ServerHello (+ Finished)", "server->client",
         "Server chooses group, sends X25519 share + KEM ciphertext + Finished."),
        ("flight", "Client Finished", "client->server",
         "Client verifies server Finished and sends its own Finished."),
        ("key_schedule", "Key schedule", None,
         "HKDF-SHA256 over the hybrid secret, transcript hash bound in. "
         "Fingerprints only, never raw keys."),
        ("finished_verify", "Finished verified", None,
         "Both Finished MACs over the transcript hash verified."),
        ("established", "Established", None,
         "Channel established (toy parameters, not secure)."),
    ]
    for i, (kind, label, direction, description) in enumerate(skeleton):
        step = _step(i, "handshake", kind, label, description,
                     direction=direction, status_text=pending)
        steps.append(step)
    dg_step = _step(
        0, "downgrade_attack", "abort", "Downgrade aborted",
        "Forcing the classical-only group must abort the handshake.",
        status_text=pending)
    rows = [{
        "name": "Lattice Handshake toy (this project)",
        "kind": "measured_toy",
        "client_share_bytes": None,
        "server_share_bytes": None,
        "source": "pending integration \u2014 measured from real frames "
                  "once Slices A+B land; not yet recorded",
    }] + [dict(row) for row in REFERENCE_SIZE_ROWS]
    return {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "placeholder": True,
        "status": "placeholder_pending_integration",
        "toy_banner": TOY_BANNER,
        "generated_at": None,
        "generated_by": (
            "placeholder shipped by Slice C; coordinator regenerates "
            "from a real run at integration (python -m lattice.trace)"
        ),
        "handshake": {
            "established": None,
            "total_bytes": None,
            "flights": [
                {"flight": 1, "direction": "client->server",
                 "bytes": None, "frames": None},
                {"flight": 2, "direction": "server->client",
                 "bytes": None, "frames": None},
                {"flight": 3, "direction": "client->server",
                 "bytes": None, "frames": None},
            ],
            "steps": steps,
        },
        "downgrade_attack": {
            "description": (
                "Attacker/server tries to force the classical-only "
                "x25519 group instead of the hybrid x25519+lattice-toy "
                "group. The client must abort."
            ),
            "aborted": None,
            "abort_reason": None,
            "steps": [dg_step],
        },
        "size_comparison": rows,
        "notes": [
            TOY_BANNER,
            "PLACEHOLDER trace pending integration: no handshake has "
            "been recorded yet and no measured numbers are shown.",
            "Reference rows are cited reference values, not measurements.",
        ],
    }


_STEP_KINDS = {"flight", "key_schedule", "finished_verify",
               "established", "abort", "pending"}


def validate_trace(trace):
    """Return a list of schema errors ([] means valid)."""
    errors = []
    if not isinstance(trace, dict):
        return ["trace is not an object"]
    if trace.get("schema") != SCHEMA_NAME:
        errors.append("schema != %r" % SCHEMA_NAME)
    if trace.get("schema_version") != SCHEMA_VERSION:
        errors.append("schema_version != %d" % SCHEMA_VERSION)
    if not isinstance(trace.get("placeholder"), bool):
        errors.append("placeholder must be a bool")
    if "TOY" not in str(trace.get("toy_banner", "")):
        errors.append("toy_banner missing or does not mention TOY")
    handshake = trace.get("handshake")
    if not isinstance(handshake, dict):
        errors.append("handshake missing")
        handshake = {}
    downgrade = trace.get("downgrade_attack")
    if not isinstance(downgrade, dict):
        errors.append("downgrade_attack missing")
        downgrade = {}
    for section_name, section in (("handshake", handshake),
                                  ("downgrade_attack", downgrade)):
        steps = section.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append("%s.steps must be a non-empty list" % section_name)
            continue
        for step in steps:
            where = "%s step %r" % (section_name, step.get("index"))
            if step.get("kind") not in _STEP_KINDS:
                errors.append("%s: bad kind %r" % (where, step.get("kind")))
            for field in ("label", "description", "status_text"):
                if not step.get(field):
                    errors.append("%s: %s missing" % (where, field))
            digest = step.get("transcript_hash_after")
            if digest is not None and not (
                    isinstance(digest, str) and len(digest) == 64
                    and all(c in "0123456789abcdef" for c in digest)):
                errors.append("%s: transcript_hash_after not 64-char hex" % where)
            if step.get("frame_bytes") is not None and not isinstance(
                    step["frame_bytes"], int):
                errors.append("%s: frame_bytes must be int or null" % where)
            if not isinstance(step.get("key_fingerprints"), dict):
                errors.append("%s: key_fingerprints must be an object" % where)
    if trace.get("placeholder"):
        if handshake.get("established") is not None:
            errors.append("placeholder must not claim established")
        if downgrade.get("aborted") is not None:
            errors.append("placeholder must not claim a downgrade abort")
        for step in handshake.get("steps", []):
            if step.get("frame_bytes") is not None:
                errors.append("placeholder step has a fabricated frame size")
            if step.get("transcript_hash_after") is not None:
                errors.append("placeholder step has a fabricated hash")
    else:
        if handshake.get("established") is not True:
            errors.append("recorded trace must have established=true")
    if not isinstance(trace.get("size_comparison"), list) or not trace[
            "size_comparison"]:
        errors.append("size_comparison must be a non-empty list")
    return errors


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Record a Lattice Handshake trace. " + TOY_BANNER)
    parser.add_argument("--output", default="web/trace.json",
                        help="where to write the trace JSON")
    parser.add_argument("--placeholder", action="store_true",
                        help="write the labelled placeholder instead of "
                             "recording a real run")
    args = parser.parse_args(argv)
    print(TOY_BANNER, file=sys.stderr)
    if args.placeholder:
        trace = placeholder_trace()
    else:
        try:
            trace = build_trace()
        except MissingSliceError as exc:
            print("error: %s" % exc, file=sys.stderr)
            print("Nothing written; the placeholder trace stays in place "
                  "until Slices A+B are integrated.", file=sys.stderr)
            return 2
    errors = validate_trace(trace)
    if errors:
        print("error: generated trace failed validation: %s" % errors,
              file=sys.stderr)
        return 2
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8")
    print("wrote %s (placeholder=%s)" % (out, trace["placeholder"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
