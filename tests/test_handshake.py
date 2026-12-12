"""Handshake state-machine tests, incl. downgrade-attack scenarios.

EDUCATIONAL TOY -- see CONTRACT.md. Crypto is the labelled test stub in
tests/stub_crypto.py (Slice A provides the real modules; the protocol
code under test is identical either way).
"""

import unittest

from lattice import wire
from lattice.handshake import (
    Client,
    DowngradeError,
    FinishedError,
    HandshakeError,
    Server,
    State,
    StateError,
)
from lattice.wire import (
    DOWNGRADE_SENTINEL,
    GROUP_X25519,
    GROUP_X25519_LATTICE_TOY,
    VERSION_0_9,
    VERSION_1_0,
)

try:
    from tests.stub_crypto import stub_crypto
except ImportError:  # when tests/ itself is on sys.path
    from stub_crypto import stub_crypto


def make_pair(client_kwargs=None, server_kwargs=None):
    crypto = stub_crypto()
    client = Client(crypto=crypto, **(client_kwargs or {}))
    server = Server(crypto=crypto, **(server_kwargs or {}))
    return client, server


def run_handshake(client, server, tamper_client_hello=None):
    """Drive a full handshake; returns (client_hello, server_frames,
    client_finished). ``tamper_client_hello`` rewrites the ClientHello
    frame in flight, simulating a MITM."""
    client_hello = client.start()
    on_wire = (tamper_client_hello(client_hello)
               if tamper_client_hello else client_hello)
    server_frames = server.handle_client_hello(on_wire)
    client.handle_server_hello(server_frames[0])
    client_finished = client.handle_finished(server_frames[1])
    server.handle_finished(client_finished)
    return client_hello, server_frames, client_finished


def strip_hybrid_group(frame):
    """MITM: remove the hybrid group + its share from a ClientHello."""
    hello = wire.decode_client_hello(frame)
    return wire.encode_client_hello(wire.ClientHello(
        versions=hello.versions,
        groups=tuple(g for g in hello.groups
                     if g != GROUP_X25519_LATTICE_TOY),
        client_random=hello.client_random,
        key_shares={g: s for g, s in hello.key_shares.items()
                    if g != GROUP_X25519_LATTICE_TOY}))


def strip_top_version(frame):
    """MITM: remove the highest offered version from a ClientHello."""
    hello = wire.decode_client_hello(frame)
    return wire.encode_client_hello(wire.ClientHello(
        versions=tuple(v for v in hello.versions if v != VERSION_1_0),
        groups=hello.groups,
        client_random=hello.client_random,
        key_shares=hello.key_shares))


class HappyPathTests(unittest.TestCase):
    def test_hybrid_handshake_and_app_data(self):
        client, server = make_pair()
        run_handshake(client, server)
        self.assertIs(client.state, State.ESTABLISHED)
        self.assertIs(server.state, State.ESTABLISHED)
        self.assertEqual(client.chosen_group, GROUP_X25519_LATTICE_TOY)
        self.assertEqual(client.chosen_version, VERSION_1_0)
        # Transcripts agree byte-for-byte.
        self.assertEqual(client.transcript_hash(), server.transcript_hash())
        # App data both directions, multiple records (sequence numbers).
        for i in range(3):
            frame = client.send_app_data(b"ping %d" % i)
            self.assertEqual(server.receive_app_data(frame), b"ping %d" % i)
            frame = server.send_app_data(b"pong %d" % i)
            self.assertEqual(client.receive_app_data(frame), b"pong %d" % i)

    def test_classical_only_handshake(self):
        client, server = make_pair(
            client_kwargs={"groups": (GROUP_X25519,)})
        run_handshake(client, server)
        self.assertEqual(client.chosen_group, GROUP_X25519)
        frame = client.send_app_data(b"classical hello")
        self.assertEqual(server.receive_app_data(frame), b"classical hello")

    def test_legit_legacy_server_version(self):
        # A server whose maximum really is 0.9 sends no sentinel, so a
        # client offering 1.0 negotiates 0.9 cleanly.
        client, server = make_pair(
            server_kwargs={"versions": (VERSION_0_9,)})
        run_handshake(client, server)
        self.assertEqual(client.chosen_version, VERSION_0_9)
        self.assertIs(client.state, State.ESTABLISHED)

    def test_sessions_derive_independent_keys(self):
        # Same plaintext in two sessions must not produce the same
        # record bytes (fresh ephemerals + randoms each time).
        records = []
        for _ in range(2):
            client, server = make_pair()
            run_handshake(client, server)
            records.append(client.send_app_data(b"same plaintext"))
        self.assertNotEqual(records[0], records[1])

    def test_tampered_app_data_rejected(self):
        client, server = make_pair()
        run_handshake(client, server)
        frame = bytearray(client.send_app_data(b"secret-ish"))
        frame[-1] ^= 0x01
        with self.assertRaises(HandshakeError):
            server.receive_app_data(bytes(frame))
        self.assertIs(server.state, State.ABORTED)


class DowngradeTests(unittest.TestCase):
    def test_stripped_hybrid_group_aborts_by_policy(self):
        # MITM strips the hybrid group; server (honest, supports both)
        # can only choose x25519. Default client policy refuses a group
        # weaker than the strongest it offered.
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(
            strip_hybrid_group(client_hello))
        self.assertEqual(server.chosen_group, GROUP_X25519)
        with self.assertRaises(DowngradeError):
            client.handle_server_hello(server_frames[0])
        self.assertIs(client.state, State.ABORTED)

    def test_stripped_hybrid_group_breaks_finished(self):
        # Even a client that explicitly allows fallback to a weaker
        # group is protected: its transcript contains the original
        # ClientHello, the server's contains the stripped one, so the
        # server Finished MAC does not verify.
        client, server = make_pair(
            client_kwargs={"allow_weaker_group": True})
        client_hello = client.start()
        server_frames = server.handle_client_hello(
            strip_hybrid_group(client_hello))
        client.handle_server_hello(server_frames[0])  # policy allows it
        self.assertIs(client.state, State.KEYS_DERIVED)
        with self.assertRaises(FinishedError):
            client.handle_finished(server_frames[1])
        self.assertIs(client.state, State.ABORTED)

    def test_weak_chosen_group_refused(self):
        # No MITM: a genuinely classical-only server. Default policy
        # still refuses, because the client offered hybrid.
        client, server = make_pair(
            server_kwargs={"groups": (GROUP_X25519,)})
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        with self.assertRaises(DowngradeError):
            client.handle_server_hello(server_frames[0])
        self.assertIs(client.state, State.ABORTED)

    def test_weak_group_allowed_only_with_explicit_opt_in(self):
        client, server = make_pair(
            client_kwargs={"allow_weaker_group": True},
            server_kwargs={"groups": (GROUP_X25519,)})
        run_handshake(client, server)
        self.assertEqual(client.chosen_group, GROUP_X25519)
        self.assertIs(client.state, State.ESTABLISHED)

    def test_version_sentinel_aborts(self):
        # MITM strips version 1.0; server supports 1.0 but negotiates
        # 0.9 and embeds the sentinel; client offered 1.0 -> abort.
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(
            strip_top_version(client_hello))
        self.assertEqual(server.chosen_version, VERSION_0_9)
        server_hello = wire.decode_server_hello(server_frames[0])
        self.assertEqual(server_hello.server_random[-8:],
                         DOWNGRADE_SENTINEL)
        with self.assertRaises(DowngradeError):
            client.handle_server_hello(server_frames[0])
        self.assertIs(client.state, State.ABORTED)

    def test_unoffered_group_choice_refused(self):
        client, server = make_pair(
            client_kwargs={"groups": (GROUP_X25519,)})
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        hello = wire.decode_server_hello(server_frames[0])
        forged = wire.encode_server_hello(wire.ServerHello(
            chosen_version=hello.chosen_version,
            chosen_group=GROUP_X25519_LATTICE_TOY,
            server_random=hello.server_random,
            key_share_group=GROUP_X25519_LATTICE_TOY,
            key_share=hello.key_share))
        with self.assertRaises(DowngradeError):
            client.handle_server_hello(forged)
        self.assertIs(client.state, State.ABORTED)


class FinishedTests(unittest.TestCase):
    def test_tampered_server_finished_aborts(self):
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        client.handle_server_hello(server_frames[0])
        bad = bytearray(server_frames[1])
        bad[-1] ^= 0x01
        with self.assertRaises(FinishedError):
            client.handle_finished(bytes(bad))
        self.assertIs(client.state, State.ABORTED)

    def test_tampered_client_finished_aborts(self):
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        client.handle_server_hello(server_frames[0])
        client_finished = bytearray(client.handle_finished(server_frames[1]))
        client_finished[-1] ^= 0x01
        with self.assertRaises(FinishedError):
            server.handle_finished(bytes(client_finished))
        self.assertIs(server.state, State.ABORTED)

    def test_server_finished_not_accepted_by_server(self):
        # Direction-specific finished keys: reflecting the server's own
        # Finished back at it must not verify as the client's.
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        with self.assertRaises(FinishedError):
            server.handle_finished(server_frames[1])
        self.assertIs(server.state, State.ABORTED)


class StateMachineTests(unittest.TestCase):
    def test_no_app_data_before_established_client(self):
        client, _server = make_pair()
        with self.assertRaises(StateError):
            client.send_app_data(b"too soon")
        client.start()
        with self.assertRaises(StateError):
            client.send_app_data(b"still too soon")
        # Local misuse does not abort the session.
        self.assertIs(client.state, State.HELLO_SENT)

    def test_no_app_data_before_established_server(self):
        client, server = make_pair()
        with self.assertRaises(StateError):
            server.send_app_data(b"too soon")
        client_hello = client.start()
        server.handle_client_hello(client_hello)
        # Server has sent its Finished but not yet verified the client's.
        with self.assertRaises(StateError):
            server.send_app_data(b"not yet")
        self.assertIs(server.state, State.KEYS_DERIVED)

    def test_early_app_data_from_peer_aborts(self):
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(client_hello)
        client.handle_server_hello(server_frames[0])
        early = wire.encode_application_data(
            wire.ApplicationData(data=b"premature record bytes"))
        with self.assertRaises(HandshakeError):
            client.receive_app_data(early)
        self.assertIs(client.state, State.ABORTED)

    def test_out_of_order_messages_rejected(self):
        client, server = make_pair()
        with self.assertRaises(StateError):
            client.handle_finished(b"\x03\x00\x00\x20" + bytes(32))
        client_hello = client.start()
        with self.assertRaises(StateError):
            client.start()  # second ClientHello
        server_frames = server.handle_client_hello(client_hello)
        with self.assertRaises(StateError):
            server.handle_client_hello(client_hello)  # replay
        client.handle_server_hello(server_frames[0])
        with self.assertRaises(StateError):
            client.handle_server_hello(server_frames[0])  # replay

    def test_aborted_endpoint_stays_aborted(self):
        client, server = make_pair()
        client_hello = client.start()
        server_frames = server.handle_client_hello(
            strip_hybrid_group(client_hello))
        with self.assertRaises(DowngradeError):
            client.handle_server_hello(server_frames[0])
        with self.assertRaises(StateError):
            client.handle_finished(server_frames[1])
        with self.assertRaises(StateError):
            client.send_app_data(b"nope")

    def test_no_mutual_group_aborts_server(self):
        client, server = make_pair(
            client_kwargs={"groups": (GROUP_X25519,)},
            server_kwargs={"groups": (GROUP_X25519_LATTICE_TOY,)})
        client_hello = client.start()
        with self.assertRaises(HandshakeError):
            server.handle_client_hello(client_hello)
        self.assertIs(server.state, State.ABORTED)

    def test_no_mutual_version_aborts_server(self):
        client, server = make_pair(
            client_kwargs={"versions": (VERSION_0_9,)},
            server_kwargs={"versions": (VERSION_1_0,)})
        client_hello = client.start()
        with self.assertRaises(HandshakeError):
            server.handle_client_hello(client_hello)
        self.assertIs(server.state, State.ABORTED)

    def test_malformed_client_hello_aborts_server(self):
        _client, server = make_pair()
        with self.assertRaises(HandshakeError):
            server.handle_client_hello(b"\x01\x00\x00\x02\xff\xff")
        self.assertIs(server.state, State.ABORTED)


if __name__ == "__main__":
    unittest.main()
