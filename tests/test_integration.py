"""Integration: real crypto + real handshake, end to end.

EDUCATIONAL TOY — insecure parameters. These tests prove the slices
compose; they make no security claim.
"""
import unittest

from lattice.handshake import Client, Server, State


def run_handshake(client, server):
    ch = client.start()
    sh, server_finished = server.handle_client_hello(ch)
    client.handle_server_hello(sh)
    client_finished = client.handle_finished(server_finished)
    server.handle_finished(client_finished)
    return ch, sh, server_finished, client_finished


class TestRealHandshake(unittest.TestCase):
    def test_hybrid_established_and_app_data(self):
        client, server = Client(), Server()
        frames = run_handshake(client, server)
        self.assertEqual(client.state, State.ESTABLISHED)
        self.assertEqual(server.state, State.ESTABLISHED)
        # Measured frame sizes from the real encoding.
        self.assertEqual([len(f) for f in frames], [343, 364, 36, 36])
        msg = b"hello post-quantum future (toy)"
        self.assertEqual(server.receive_app_data(client.send_app_data(msg)), msg)
        reply = b"acknowledged"
        self.assertEqual(client.receive_app_data(server.send_app_data(reply)), reply)

    def test_tampered_app_data_rejected(self):
        client, server = Client(), Server()
        run_handshake(client, server)
        frame = bytearray(client.send_app_data(b"secret-ish"))
        frame[-1] ^= 1
        with self.assertRaises(Exception):
            server.receive_app_data(bytes(frame))


if __name__ == "__main__":
    unittest.main()
