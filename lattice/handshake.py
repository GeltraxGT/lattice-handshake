"""Client/server handshake state machines for Lattice Handshake.

WARNING: EDUCATIONAL TOY. Toy parameters, insecure by design, no security
claim. Never use for real data. Not a TLS replacement, not ML-KEM.
See CONTRACT.md / SPEC.md.

TLS-1.3-like flights over an in-process transport: every method returns
the frame(s) to deliver to the peer; no sockets are required.

    Client                                    Server
    ------                                    ------
    start()            -- ClientHello ----->  handle_client_hello()
                       <- ServerHello ------    (returns both frames)
                       <- Finished ---------
    handle_server_hello()
    handle_finished()  -- Finished -------->  handle_finished()
    [ESTABLISHED]                             [ESTABLISHED]
    send_app_data()    -- ApplicationData ->  receive_app_data()
    receive_app_data() <- ApplicationData --  send_app_data()

Crypto is dependency-injected. By default the real Slice A modules are
imported (``lattice.kem``, ``lattice.x25519``, ``lattice.kdf``,
``lattice.record``); tests inject a labelled stub with the same shape:

    kem.keygen(coins=None) -> (pk, sk)
    kem.encaps(pk, coins=None) -> (ct, ss)
    kem.decaps(sk, ct) -> ss
    kem.PK_BYTES / kem.CT_BYTES / kem.SS_BYTES
    x25519.generate_keypair() -> (priv, pub)
    x25519.shared_secret(priv, pub) -> bytes
    kdf.hkdf(ikm, salt, info, length) -> bytes
    record.seal(key, iv, seq, plaintext) -> bytes
    record.open(key, iv, seq, data) -> bytes   (raises on auth failure)

Key schedule (SPEC.md section 6): the shared secret is
``x25519_secret || kem_secret`` for the hybrid group (just the X25519
secret for the classical group). It is fed to HKDF-SHA256 with the
transcript hash -- SHA-256 over every handshake frame byte in order,
including the full offered version/group lists -- as salt, and
direction-specific labels as info. Finished is HMAC-SHA256 over the
transcript hash under a direction-specific finished key.

Downgrade protection, three layers (SPEC.md section 7):
  (a) the transcript covers the offered lists, so stripping the hybrid
      group in flight makes the two transcripts differ and Finished
      verification fails;
  (b) client policy refuses a chosen group weaker than the strongest
      group it offered, unless the caller explicitly opted into
      fallback with ``allow_weaker_group=True`` (for talking to a
      classical-only server; layer (a) still catches stripping);
  (c) version sentinel: a server negotiating below its maximum version
      embeds a fixed sentinel in its random; a client that offered
      higher aborts on seeing it.

Any verification failure moves the endpoint to ABORTED, from which no
further operation is possible. No application data is sent or accepted
before ESTABLISHED.
"""

import hashlib
import hmac
import os
from enum import Enum

from . import wire
from .wire import (
    DOWNGRADE_SENTINEL,
    GROUP_STRENGTH,
    GROUP_X25519,
    GROUP_X25519_LATTICE_TOY,
    RANDOM_BYTES,
    SUPPORTED_GROUPS,
    SUPPORTED_VERSIONS,
)

X25519_PUBLIC_BYTES = 32
APP_KEY_BYTES = 32  # ChaCha20 key
APP_IV_BYTES = 12  # ChaCha20 nonce; record layer XORs in the sequence no.
FINISHED_KEY_BYTES = 32
MAX_PLAINTEXT_BYTES = 16384

_LABEL_PREFIX = b"lattice-handshake/v1 "


class State(Enum):
    START = "START"
    HELLO_SENT = "HELLO_SENT"
    HELLO_RECEIVED = "HELLO_RECEIVED"
    KEYS_DERIVED = "KEYS_DERIVED"
    FINISHED_VERIFIED = "FINISHED_VERIFIED"
    ESTABLISHED = "ESTABLISHED"
    ABORTED = "ABORTED"


class HandshakeError(Exception):
    """Base class for handshake failures. The endpoint is ABORTED."""


class StateError(HandshakeError):
    """Operation not valid in the current state (local API misuse)."""


class DowngradeError(HandshakeError):
    """Negotiation was weaker than policy allows (possible attack)."""


class FinishedError(HandshakeError):
    """Finished MAC verification failed (transcript/key mismatch)."""


class Crypto:
    """Bundle of crypto modules/functions the handshake depends on.

    ``kem``, ``x25519`` and ``record`` are module-like objects;
    ``hkdf`` is a callable ``(ikm, salt, info, length) -> bytes``.
    """

    def __init__(self, kem, x25519, hkdf, record):
        self.kem = kem
        self.x25519 = x25519
        self.hkdf = hkdf
        self.record = record


def default_crypto():
    """Import the real Slice A crypto modules (lazy: importing this
    module must not fail before they exist)."""
    from . import kem, kdf, record, x25519

    return Crypto(kem=kem, x25519=x25519, hkdf=kdf.hkdf, record=record)


class _Keys:
    __slots__ = ("client_finished", "server_finished",
                 "client_app_key", "client_app_iv",
                 "server_app_key", "server_app_iv")


def _derive_keys(crypto, shared_secret, transcript_hash):
    """HKDF key schedule bound to the transcript hash (SPEC section 6)."""
    handshake_secret = crypto.hkdf(
        shared_secret, transcript_hash,
        _LABEL_PREFIX + b"handshake secret", 32)
    keys = _Keys()
    keys.client_finished = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"client finished", FINISHED_KEY_BYTES)
    keys.server_finished = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"server finished", FINISHED_KEY_BYTES)
    keys.client_app_key = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"client app key", APP_KEY_BYTES)
    keys.client_app_iv = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"client app iv", APP_IV_BYTES)
    keys.server_app_key = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"server app key", APP_KEY_BYTES)
    keys.server_app_iv = crypto.hkdf(
        handshake_secret, transcript_hash,
        _LABEL_PREFIX + b"server app iv", APP_IV_BYTES)
    return keys


def _finished_mac(finished_key, transcript_hash):
    return hmac.new(finished_key, transcript_hash, hashlib.sha256).digest()


class _Endpoint:
    """Shared state/transcript/app-data plumbing for both roles."""

    role = "?"

    def __init__(self, crypto, rng):
        self._crypto = crypto if crypto is not None else default_crypto()
        self._rng = rng if rng is not None else os.urandom
        self.state = State.START
        self.chosen_version = None
        self.chosen_group = None
        self._transcript = bytearray()
        self._keys = None
        self._send_seq = 0
        self._recv_seq = 0

    # -- transcript -----------------------------------------------------
    def _add_to_transcript(self, frame):
        self._transcript += frame

    def transcript_hash(self):
        """SHA-256 over every handshake frame byte so far, in order."""
        return hashlib.sha256(bytes(self._transcript)).digest()

    # -- state helpers --------------------------------------------------
    def _abort(self, error):
        self.state = State.ABORTED
        raise error

    def _require(self, *states):
        if self.state is State.ABORTED:
            raise StateError("%s is ABORTED; no further operations" % self.role)
        if self.state not in states:
            raise StateError(
                "%s cannot do this in state %s (expected %s)"
                % (self.role, self.state.value,
                   "/".join(s.value for s in states)))

    # -- application data ----------------------------------------------
    def send_app_data(self, plaintext):
        """Seal one application-data record. ESTABLISHED only.

        Local misuse (too early / too large) raises StateError without
        aborting the session: nothing reached the wire.
        """
        self._require(State.ESTABLISHED)
        if len(plaintext) > MAX_PLAINTEXT_BYTES:
            raise StateError("plaintext %d bytes exceeds cap %d"
                             % (len(plaintext), MAX_PLAINTEXT_BYTES))
        key, iv = self._send_key_iv()
        record_bytes = self._crypto.record.seal(
            key, iv, self._send_seq, bytes(plaintext))
        self._send_seq += 1
        return wire.encode_application_data(
            wire.ApplicationData(data=record_bytes))

    def receive_app_data(self, frame):
        """Open one application-data record. ESTABLISHED only.

        App data arriving before ESTABLISHED is a peer protocol
        violation and aborts the session.
        """
        if self.state is not State.ESTABLISHED:
            self._abort(HandshakeError(
                "%s received application data in state %s"
                % (self.role, self.state.value)))
        try:
            app_data = wire.decode_application_data(frame)
        except wire.WireError as exc:
            self._abort(HandshakeError("malformed application data: %s" % exc))
        key, iv = self._recv_key_iv()
        try:
            plaintext = self._crypto.record.open(
                key, iv, self._recv_seq, app_data.data)
        except Exception as exc:
            self._abort(HandshakeError(
                "application data record failed to open: %s" % exc))
        self._recv_seq += 1
        return plaintext

    def _send_key_iv(self):  # pragma: no cover - overridden
        raise NotImplementedError

    def _recv_key_iv(self):  # pragma: no cover - overridden
        raise NotImplementedError


class Client(_Endpoint):
    """Handshake client.

    ``versions``/``groups`` are offered in preference order (strongest
    first). By default the client refuses any chosen group weaker than
    the strongest it offered; pass ``allow_weaker_group=True`` only to
    deliberately interoperate with a weaker-only server (transcript +
    Finished still detect in-flight stripping).
    """

    role = "client"

    def __init__(self, crypto=None, versions=SUPPORTED_VERSIONS,
                 groups=SUPPORTED_GROUPS, allow_weaker_group=False,
                 rng=None):
        super().__init__(crypto, rng)
        if not versions or not groups:
            raise ValueError("client must offer at least one version/group")
        unknown = [g for g in groups if g not in GROUP_STRENGTH]
        if unknown:
            raise ValueError("unknown groups: %r" % (unknown,))
        self.versions = tuple(versions)
        self.groups = tuple(groups)
        self.allow_weaker_group = allow_weaker_group
        self._x25519_priv = None
        self._kem_sk = None

    def _send_key_iv(self):
        return self._keys.client_app_key, self._keys.client_app_iv

    def _recv_key_iv(self):
        return self._keys.server_app_key, self._keys.server_app_iv

    def start(self):
        """Build the ClientHello frame. One ephemeral X25519 keypair and
        (if the hybrid group is offered) one ephemeral KEM keypair are
        generated; the X25519 public key is reused across group shares."""
        self._require(State.START)
        self._x25519_priv, x25519_pub = self._crypto.x25519.generate_keypair()
        if len(x25519_pub) != X25519_PUBLIC_BYTES:
            self._abort(HandshakeError("x25519 public key has wrong length"))
        kem_pk = None
        if GROUP_X25519_LATTICE_TOY in self.groups:
            kem_pk, self._kem_sk = self._crypto.kem.keygen()
        shares = {}
        for group in self.groups:
            if group == GROUP_X25519_LATTICE_TOY:
                shares[group] = x25519_pub + kem_pk
            elif group == GROUP_X25519:
                shares[group] = x25519_pub
        frame = wire.encode_client_hello(wire.ClientHello(
            versions=self.versions,
            groups=self.groups,
            client_random=self._rng(RANDOM_BYTES),
            key_shares=shares))
        self._add_to_transcript(frame)
        self.state = State.HELLO_SENT
        return frame

    def handle_server_hello(self, frame):
        """Validate the ServerHello, run downgrade policy, derive keys."""
        self._require(State.HELLO_SENT)
        try:
            hello = wire.decode_server_hello(frame)
        except wire.WireError as exc:
            self._abort(HandshakeError("malformed ServerHello: %s" % exc))

        # Negotiation sanity: the server may only choose what was offered.
        if hello.chosen_version not in self.versions:
            self._abort(DowngradeError(
                "server chose version 0x%04x that was not offered"
                % hello.chosen_version))
        if hello.chosen_group not in self.groups:
            self._abort(DowngradeError(
                "server chose group 0x%04x that was not offered"
                % hello.chosen_group))
        if hello.key_share_group != hello.chosen_group:
            self._abort(HandshakeError(
                "ServerHello key share group does not match chosen group"))

        # Downgrade layer (c): version sentinel.
        if (hello.chosen_version < max(self.versions)
                and hello.server_random[-len(DOWNGRADE_SENTINEL):]
                == DOWNGRADE_SENTINEL):
            self._abort(DowngradeError(
                "version downgrade sentinel present: server supports a "
                "higher version than negotiated 0x%04x, but client "
                "offered up to 0x%04x"
                % (hello.chosen_version, max(self.versions))))

        # Downgrade layer (b): group strength policy.
        strongest_offered = max(self.groups, key=lambda g: GROUP_STRENGTH[g])
        if (GROUP_STRENGTH[hello.chosen_group]
                < GROUP_STRENGTH[strongest_offered]
                and not self.allow_weaker_group):
            self._abort(DowngradeError(
                "server chose weaker group 0x%04x than strongest offered "
                "0x%04x; refusing (allow_weaker_group is off)"
                % (hello.chosen_group, strongest_offered)))

        self.chosen_version = hello.chosen_version
        self.chosen_group = hello.chosen_group
        self._add_to_transcript(frame)

        shared_secret = self._shared_secret(hello)
        self._keys = _derive_keys(
            self._crypto, shared_secret, self.transcript_hash())
        self.state = State.KEYS_DERIVED

    def _shared_secret(self, hello):
        share = hello.key_share
        if self.chosen_group == GROUP_X25519:
            if len(share) != X25519_PUBLIC_BYTES:
                self._abort(HandshakeError(
                    "x25519 key share must be %d bytes, got %d"
                    % (X25519_PUBLIC_BYTES, len(share))))
            return self._crypto.x25519.shared_secret(self._x25519_priv, share)
        # Hybrid: x25519 public (32) || KEM ciphertext.
        ct_len = self._crypto.kem.CT_BYTES
        if len(share) != X25519_PUBLIC_BYTES + ct_len:
            self._abort(HandshakeError(
                "hybrid key share must be %d bytes, got %d"
                % (X25519_PUBLIC_BYTES + ct_len, len(share))))
        x25519_secret = self._crypto.x25519.shared_secret(
            self._x25519_priv, share[:X25519_PUBLIC_BYTES])
        kem_secret = self._crypto.kem.decaps(
            self._kem_sk, share[X25519_PUBLIC_BYTES:])
        if len(kem_secret) != self._crypto.kem.SS_BYTES:
            self._abort(HandshakeError("KEM shared secret has wrong length"))
        return x25519_secret + kem_secret

    def handle_finished(self, frame):
        """Verify the server Finished; return the client Finished frame.

        On success the client is ESTABLISHED (it has verified the server
        and sent its own Finished). The client Finished MAC covers the
        transcript including the server Finished frame, binding the two.
        """
        self._require(State.KEYS_DERIVED)
        try:
            finished = wire.decode_finished(frame)
        except wire.WireError as exc:
            self._abort(HandshakeError("malformed Finished: %s" % exc))
        expected = _finished_mac(
            self._keys.server_finished, self.transcript_hash())
        if not hmac.compare_digest(finished.verify_data, expected):
            self._abort(FinishedError(
                "server Finished verification failed "
                "(transcript or key mismatch; possible downgrade attack)"))
        self._add_to_transcript(frame)
        self.state = State.FINISHED_VERIFIED
        own = wire.encode_finished(wire.Finished(verify_data=_finished_mac(
            self._keys.client_finished, self.transcript_hash())))
        self._add_to_transcript(own)
        self.state = State.ESTABLISHED
        return own


    def handle(self, frame):
        """Generic frame dispatch (integration convenience).

        Routes by message type to the specific handler; returns whatever
        that handler returns (frame, list of frames, or None).
        """
        msg_type = frame[0] if frame else None
        if msg_type == wire.MSG_SERVER_HELLO:
            return self.handle_server_hello(frame)
        if msg_type == wire.MSG_FINISHED:
            return self.handle_finished(frame)
        if msg_type == wire.MSG_APPLICATION_DATA:
            return self.receive_app_data(frame)
        raise HandshakeError("client cannot handle frame type %r" % (msg_type,))


class Server(_Endpoint):
    """Handshake server.

    ``versions``/``groups`` are what this server supports. The chosen
    version is the highest mutually supported; the chosen group is the
    strongest mutually supported (server preference = strength order).
    If the chosen version is below the server's maximum, the downgrade
    sentinel is embedded in the server random.
    """

    role = "server"

    def __init__(self, crypto=None, versions=SUPPORTED_VERSIONS,
                 groups=SUPPORTED_GROUPS, rng=None):
        super().__init__(crypto, rng)
        if not versions or not groups:
            raise ValueError("server must support at least one version/group")
        unknown = [g for g in groups if g not in GROUP_STRENGTH]
        if unknown:
            raise ValueError("unknown groups: %r" % (unknown,))
        self.versions = tuple(versions)
        self.groups = tuple(groups)

    def _send_key_iv(self):
        return self._keys.server_app_key, self._keys.server_app_iv

    def _recv_key_iv(self):
        return self._keys.client_app_key, self._keys.client_app_iv

    def handle_client_hello(self, frame):
        """Process ClientHello; return ``[ServerHello, Finished]`` frames."""
        self._require(State.START)
        try:
            hello = wire.decode_client_hello(frame)
        except wire.WireError as exc:
            self._abort(HandshakeError("malformed ClientHello: %s" % exc))
        self.state = State.HELLO_RECEIVED
        self._add_to_transcript(frame)

        mutual_versions = [v for v in hello.versions if v in self.versions]
        if not mutual_versions:
            self._abort(HandshakeError("no mutually supported version"))
        chosen_version = max(mutual_versions)

        mutual_groups = [g for g in hello.groups
                         if g in self.groups and g in hello.key_shares]
        if not mutual_groups:
            self._abort(HandshakeError(
                "no mutually supported group with a key share"))
        chosen_group = max(mutual_groups, key=lambda g: GROUP_STRENGTH[g])

        self.chosen_version = chosen_version
        self.chosen_group = chosen_group

        server_random = bytearray(self._rng(RANDOM_BYTES))
        if chosen_version < max(self.versions):
            # Downgrade layer (c): signal "I could have done better".
            server_random[-len(DOWNGRADE_SENTINEL):] = DOWNGRADE_SENTINEL

        share, shared_secret = self._key_exchange(
            chosen_group, hello.key_shares[chosen_group])

        server_hello_frame = wire.encode_server_hello(wire.ServerHello(
            chosen_version=chosen_version,
            chosen_group=chosen_group,
            server_random=bytes(server_random),
            key_share_group=chosen_group,
            key_share=share))
        self._add_to_transcript(server_hello_frame)

        self._keys = _derive_keys(
            self._crypto, shared_secret, self.transcript_hash())
        self.state = State.KEYS_DERIVED

        finished_frame = wire.encode_finished(wire.Finished(
            verify_data=_finished_mac(
                self._keys.server_finished, self.transcript_hash())))
        self._add_to_transcript(finished_frame)
        return [server_hello_frame, finished_frame]

    def _key_exchange(self, group, client_share):
        priv, pub = self._crypto.x25519.generate_keypair()
        if len(pub) != X25519_PUBLIC_BYTES:
            self._abort(HandshakeError("x25519 public key has wrong length"))
        if group == GROUP_X25519:
            if len(client_share) != X25519_PUBLIC_BYTES:
                self._abort(HandshakeError(
                    "x25519 key share must be %d bytes, got %d"
                    % (X25519_PUBLIC_BYTES, len(client_share))))
            secret = self._crypto.x25519.shared_secret(priv, client_share)
            return pub, secret
        # Hybrid: client share is x25519 public (32) || KEM public key;
        # server share is x25519 public (32) || KEM ciphertext.
        pk_len = self._crypto.kem.PK_BYTES
        if len(client_share) != X25519_PUBLIC_BYTES + pk_len:
            self._abort(HandshakeError(
                "hybrid key share must be %d bytes, got %d"
                % (X25519_PUBLIC_BYTES + pk_len, len(client_share))))
        x25519_secret = self._crypto.x25519.shared_secret(
            priv, client_share[:X25519_PUBLIC_BYTES])
        ct, kem_secret = self._crypto.kem.encaps(
            client_share[X25519_PUBLIC_BYTES:])
        if len(ct) != self._crypto.kem.CT_BYTES:
            self._abort(HandshakeError("KEM ciphertext has wrong length"))
        if len(kem_secret) != self._crypto.kem.SS_BYTES:
            self._abort(HandshakeError("KEM shared secret has wrong length"))
        return pub + ct, x25519_secret + kem_secret

    def handle_finished(self, frame):
        """Verify the client Finished; on success ESTABLISHED."""
        self._require(State.KEYS_DERIVED)
        try:
            finished = wire.decode_finished(frame)
        except wire.WireError as exc:
            self._abort(HandshakeError("malformed Finished: %s" % exc))
        expected = _finished_mac(
            self._keys.client_finished, self.transcript_hash())
        if not hmac.compare_digest(finished.verify_data, expected):
            self._abort(FinishedError(
                "client Finished verification failed "
                "(transcript or key mismatch; possible downgrade attack)"))
        self._add_to_transcript(frame)
        self.state = State.FINISHED_VERIFIED
        self.state = State.ESTABLISHED

    def handle(self, frame):
        """Generic frame dispatch (integration convenience)."""
        msg_type = frame[0] if frame else None
        if msg_type == wire.MSG_CLIENT_HELLO:
            return self.handle_client_hello(frame)
        if msg_type == wire.MSG_FINISHED:
            return self.handle_finished(frame)
        if msg_type == wire.MSG_APPLICATION_DATA:
            return self.receive_app_data(frame)
        raise HandshakeError("server cannot handle frame type %r" % (msg_type,))
