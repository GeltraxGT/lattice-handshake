"""Wire-format tests: round-trips and strict malformed rejection.

EDUCATIONAL TOY -- see CONTRACT.md. These tests pin the byte layout
documented in SPEC.md section 5.
"""

import unittest

from lattice import wire
from lattice.wire import (
    GROUP_X25519,
    GROUP_X25519_LATTICE_TOY,
    VERSION_0_9,
    VERSION_1_0,
    WireError,
)


def sample_client_hello():
    return wire.ClientHello(
        versions=(VERSION_1_0, VERSION_0_9),
        groups=(GROUP_X25519_LATTICE_TOY, GROUP_X25519),
        client_random=bytes(range(32)),
        key_shares={
            GROUP_X25519_LATTICE_TOY: b"\xaa" * 32 + b"\xbb" * 224,
            GROUP_X25519: b"\xaa" * 32,
        })


def sample_server_hello():
    return wire.ServerHello(
        chosen_version=VERSION_1_0,
        chosen_group=GROUP_X25519_LATTICE_TOY,
        server_random=bytes(range(32, 64)),
        key_share_group=GROUP_X25519_LATTICE_TOY,
        key_share=b"\xcc" * 32 + b"\xdd" * 288)


class RoundTripTests(unittest.TestCase):
    def test_client_hello_round_trip(self):
        hello = sample_client_hello()
        frame = wire.encode_client_hello(hello)
        self.assertEqual(frame[0], wire.MSG_CLIENT_HELLO)
        self.assertEqual(int.from_bytes(frame[1:4], "big"), len(frame) - 4)
        self.assertEqual(wire.decode_client_hello(frame), hello)

    def test_server_hello_round_trip(self):
        hello = sample_server_hello()
        frame = wire.encode_server_hello(hello)
        self.assertEqual(frame[0], wire.MSG_SERVER_HELLO)
        self.assertEqual(wire.decode_server_hello(frame), hello)

    def test_finished_round_trip(self):
        finished = wire.Finished(verify_data=b"\x5a" * 32)
        frame = wire.encode_finished(finished)
        self.assertEqual(len(frame), 4 + 32)
        self.assertEqual(wire.decode_finished(frame), finished)

    def test_application_data_round_trip(self):
        app = wire.ApplicationData(data=b"ciphertext-and-tag")
        frame = wire.encode_application_data(app)
        self.assertEqual(wire.decode_application_data(frame), app)

    def test_frame_header_layout(self):
        frame = wire.encode_frame(wire.MSG_FINISHED, b"\x00" * 32)
        self.assertEqual(frame[:4], bytes([3, 0, 0, 32]))

    def test_reencode_is_byte_identical(self):
        # Transcript hashing depends on this: decode->encode must be
        # the identity, or two honest peers could hash different bytes.
        for encode, decode, msg in (
                (wire.encode_client_hello, wire.decode_client_hello,
                 sample_client_hello()),
                (wire.encode_server_hello, wire.decode_server_hello,
                 sample_server_hello())):
            frame = encode(msg)
            self.assertEqual(encode(decode(frame)), frame)


class MalformedFrameTests(unittest.TestCase):
    def test_empty_input_rejected(self):
        with self.assertRaises(WireError):
            wire.decode_frame(b"")

    def test_short_header_rejected(self):
        with self.assertRaises(WireError):
            wire.decode_frame(b"\x01\x00\x00")

    def test_unknown_type_rejected(self):
        with self.assertRaises(WireError):
            wire.decode_frame(bytes([99, 0, 0, 0]))

    def test_truncated_body_rejected(self):
        frame = wire.encode_finished(wire.Finished(b"\x00" * 32))
        with self.assertRaises(WireError):
            wire.decode_frame(frame[:-1])

    def test_trailing_bytes_rejected(self):
        frame = wire.encode_finished(wire.Finished(b"\x00" * 32))
        with self.assertRaises(WireError):
            wire.decode_frame(frame + b"\x00")

    def test_oversized_declared_length_rejected(self):
        header = bytes([wire.MSG_APPLICATION_DATA]) + \
            (wire.MAX_FRAME_BODY + 1).to_bytes(3, "big")
        with self.assertRaises(WireError):
            wire.decode_frame(header)

    def test_oversized_body_encode_rejected(self):
        with self.assertRaises(WireError):
            wire.encode_frame(wire.MSG_APPLICATION_DATA,
                              bytes(wire.MAX_FRAME_BODY + 1))

    def test_wrong_message_type_rejected(self):
        frame = wire.encode_server_hello(sample_server_hello())
        with self.assertRaises(WireError):
            wire.decode_client_hello(frame)


class MalformedBodyTests(unittest.TestCase):
    def test_finished_wrong_length_rejected(self):
        frame = wire.encode_frame(wire.MSG_FINISHED, b"\x00" * 31)
        with self.assertRaises(WireError):
            wire.decode_finished(frame)
        with self.assertRaises(WireError):
            wire.encode_finished(wire.Finished(b"\x00" * 33))

    def test_empty_application_data_rejected(self):
        frame = wire.encode_frame(wire.MSG_APPLICATION_DATA, b"")
        with self.assertRaises(WireError):
            wire.decode_application_data(frame)
        with self.assertRaises(WireError):
            wire.encode_application_data(wire.ApplicationData(b""))

    def test_client_hello_trailing_body_bytes_rejected(self):
        frame = wire.encode_client_hello(sample_client_hello())
        body = frame[4:] + b"\x00"
        with self.assertRaises(WireError):
            wire.decode_client_hello(
                wire.encode_frame(wire.MSG_CLIENT_HELLO, body))

    def test_client_hello_truncated_share_rejected(self):
        frame = wire.encode_client_hello(sample_client_hello())
        with self.assertRaises(WireError):
            wire.decode_client_hello(
                wire.encode_frame(wire.MSG_CLIENT_HELLO, frame[4:-10]))

    def test_duplicate_groups_rejected(self):
        hello = wire.ClientHello(
            versions=(VERSION_1_0,),
            groups=(GROUP_X25519, GROUP_X25519),
            client_random=bytes(32),
            key_shares={GROUP_X25519: b"\xaa" * 32})
        with self.assertRaises(WireError):
            wire.encode_client_hello(hello)

    def test_duplicate_versions_rejected_on_decode(self):
        body = (bytes([2]) + VERSION_1_0.to_bytes(2, "big") * 2
                + bytes([1]) + GROUP_X25519.to_bytes(2, "big")
                + bytes(32)
                + bytes([1]) + GROUP_X25519.to_bytes(2, "big")
                + (32).to_bytes(2, "big") + b"\xaa" * 32)
        with self.assertRaises(WireError):
            wire.decode_client_hello(
                wire.encode_frame(wire.MSG_CLIENT_HELLO, body))

    def test_zero_count_list_rejected(self):
        body = bytes([0])  # zero versions
        with self.assertRaises(WireError):
            wire.decode_client_hello(
                wire.encode_frame(wire.MSG_CLIENT_HELLO, body))

    def test_oversized_share_rejected(self):
        hello = wire.ClientHello(
            versions=(VERSION_1_0,),
            groups=(GROUP_X25519,),
            client_random=bytes(32),
            key_shares={GROUP_X25519: bytes(wire.MAX_SHARE_BYTES + 1)})
        with self.assertRaises(WireError):
            wire.encode_client_hello(hello)

    def test_bad_random_length_rejected_on_encode(self):
        hello = wire.ClientHello(
            versions=(VERSION_1_0,),
            groups=(GROUP_X25519,),
            client_random=bytes(31),
            key_shares={GROUP_X25519: b"\xaa" * 32})
        with self.assertRaises(WireError):
            wire.encode_client_hello(hello)

    def test_server_hello_truncated_rejected(self):
        frame = wire.encode_server_hello(sample_server_hello())
        with self.assertRaises(WireError):
            wire.decode_server_hello(
                wire.encode_frame(wire.MSG_SERVER_HELLO, frame[4:-5]))


if __name__ == "__main__":
    unittest.main()
