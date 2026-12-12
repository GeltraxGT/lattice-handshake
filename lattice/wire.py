"""Wire format for the Lattice Handshake protocol.

WARNING: EDUCATIONAL TOY. Toy parameters, insecure by design, no security
claim. Never use for real data. Not a TLS replacement, not ML-KEM.
See CONTRACT.md / SPEC.md.

Every handshake message is a length-prefixed binary frame:

    +--------+----------+----------+
    | type   | length   | body     |
    | 1 byte | 3 bytes  | variable |
    +--------+----------+----------+

``length`` is the body length in bytes, big-endian (TLS-style). Parsing is
strict: truncated frames, trailing bytes, oversized bodies, unknown types,
duplicate list entries and malformed inner fields are all rejected with
:class:`WireError`. Nothing is silently ignored -- a parser that "skips"
bytes it does not understand is how downgrade attacks get in.
"""

from dataclasses import dataclass

# --------------------------------------------------------------------------
# Constants (documented in SPEC.md section 4)
# --------------------------------------------------------------------------

MSG_CLIENT_HELLO = 1
MSG_SERVER_HELLO = 2
MSG_FINISHED = 3
MSG_APPLICATION_DATA = 4

_KNOWN_TYPES = frozenset(
    (MSG_CLIENT_HELLO, MSG_SERVER_HELLO, MSG_FINISHED, MSG_APPLICATION_DATA)
)

HEADER_BYTES = 4  # 1-byte type + 3-byte length
MAX_FRAME_BODY = 65536  # hard cap; anything larger is rejected, not read
MAX_SHARE_BYTES = 4096
MAX_LIST_ENTRIES = 8  # versions / groups / key shares per hello

RANDOM_BYTES = 32
FINISHED_BYTES = 32  # HMAC-SHA256 output

# Protocol versions (u16, TLS-style values; private to this toy).
VERSION_1_0 = 0x0304  # current, the maximum this implementation speaks
VERSION_0_9 = 0x0303  # legacy, kept so downgrade protection is testable
SUPPORTED_VERSIONS = (VERSION_1_0, VERSION_0_9)  # strongest first
MAX_VERSION = VERSION_1_0

# Key-exchange groups (u16, private-use range 0xFE00-0xFEFF).
# Real-world analogues: X25519 is 0x001D in TLS; the hybrid
# X25519MLKEM768 group is 0x11EC (draft-ietf-tls-ecdhe-mlkem).
# This toy uses private-use ids so its frames can never be confused
# with real TLS traffic.
GROUP_X25519_LATTICE_TOY = 0xFE01  # hybrid, the default
GROUP_X25519 = 0xFE02  # classical only, exists for downgrade tests
# 0xFE03 is reserved for a future lattice-toy-only group (not implemented).
SUPPORTED_GROUPS = (GROUP_X25519_LATTICE_TOY, GROUP_X25519)  # strongest first
GROUP_STRENGTH = {GROUP_X25519_LATTICE_TOY: 2, GROUP_X25519: 1}
GROUP_NAMES = {
    GROUP_X25519_LATTICE_TOY: "x25519+lattice-toy",
    GROUP_X25519: "x25519",
}

# Downgrade sentinel (TLS 1.3 style, RFC 8446 section 4.1.3): a server
# that supports a higher version than the one it negotiated overwrites
# the last 8 bytes of its random with this constant. A client that
# offered a higher version and sees the sentinel aborts -- someone
# stripped its offer in flight.
DOWNGRADE_SENTINEL = b"LH-DOWN1"  # exactly 8 bytes
assert len(DOWNGRADE_SENTINEL) == 8


class WireError(ValueError):
    """A frame or message body failed strict parsing."""


# --------------------------------------------------------------------------
# Message bodies
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ClientHello:
    versions: tuple  # tuple[int, ...], preference order, strongest first
    groups: tuple  # tuple[int, ...], preference order, strongest first
    client_random: bytes  # 32 bytes
    key_shares: dict  # group id -> share bytes, one per offered group


@dataclass(frozen=True)
class ServerHello:
    chosen_version: int
    chosen_group: int
    server_random: bytes  # 32 bytes, last 8 may carry the sentinel
    key_share_group: int  # must equal chosen_group (checked by handshake)
    key_share: bytes


@dataclass(frozen=True)
class Finished:
    verify_data: bytes  # 32 bytes, HMAC-SHA256 over transcript hash


@dataclass(frozen=True)
class ApplicationData:
    data: bytes  # opaque record-layer bytes (ciphertext + tag)


# --------------------------------------------------------------------------
# Frame layer
# --------------------------------------------------------------------------


def encode_frame(msg_type, body):
    """Wrap ``body`` in a type+length frame."""
    if msg_type not in _KNOWN_TYPES:
        raise WireError("unknown message type: %r" % (msg_type,))
    if len(body) > MAX_FRAME_BODY:
        raise WireError("frame body too large: %d bytes" % len(body))
    return bytes([msg_type]) + len(body).to_bytes(3, "big") + bytes(body)


def decode_frame(frame):
    """Parse exactly one frame; return ``(msg_type, body)``.

    Rejects empty/truncated input, unknown types, oversized declared
    lengths, and any trailing bytes after the frame.
    """
    frame = bytes(frame)
    if len(frame) < HEADER_BYTES:
        raise WireError("frame shorter than %d-byte header" % HEADER_BYTES)
    msg_type = frame[0]
    if msg_type not in _KNOWN_TYPES:
        raise WireError("unknown message type: 0x%02x" % msg_type)
    body_len = int.from_bytes(frame[1:4], "big")
    if body_len > MAX_FRAME_BODY:
        raise WireError("declared body length %d exceeds cap %d"
                        % (body_len, MAX_FRAME_BODY))
    if len(frame) < HEADER_BYTES + body_len:
        raise WireError("truncated frame: declared %d body bytes, got %d"
                        % (body_len, len(frame) - HEADER_BYTES))
    if len(frame) > HEADER_BYTES + body_len:
        raise WireError("trailing bytes after frame: %d extra"
                        % (len(frame) - HEADER_BYTES - body_len))
    return msg_type, frame[HEADER_BYTES:]


# --------------------------------------------------------------------------
# Strict body reader / writer helpers
# --------------------------------------------------------------------------


class _Reader:
    def __init__(self, body):
        self._body = bytes(body)
        self._pos = 0

    def take(self, count, what):
        if count < 0 or self._pos + count > len(self._body):
            raise WireError("truncated %s" % what)
        chunk = self._body[self._pos:self._pos + count]
        self._pos += count
        return chunk

    def u8(self, what):
        return self.take(1, what)[0]

    def u16(self, what):
        return int.from_bytes(self.take(2, what), "big")

    def done(self, what):
        if self._pos != len(self._body):
            raise WireError("trailing bytes in %s body: %d extra"
                            % (what, len(self._body) - self._pos))


def _u16_list_bytes(values, what):
    if not 1 <= len(values) <= MAX_LIST_ENTRIES:
        raise WireError("%s list must have 1..%d entries"
                        % (what, MAX_LIST_ENTRIES))
    if len(set(values)) != len(values):
        raise WireError("duplicate entries in %s list" % what)
    out = bytearray([len(values)])
    for value in values:
        if not 0 <= value <= 0xFFFF:
            raise WireError("%s value out of u16 range: %r" % (what, value))
        out += value.to_bytes(2, "big")
    return bytes(out)


def _read_u16_list(reader, what):
    count = reader.u8(what + " count")
    if not 1 <= count <= MAX_LIST_ENTRIES:
        raise WireError("%s list count %d out of range 1..%d"
                        % (what, count, MAX_LIST_ENTRIES))
    values = tuple(reader.u16(what) for _ in range(count))
    if len(set(values)) != len(values):
        raise WireError("duplicate entries in %s list" % what)
    return values


def _share_bytes(group, share):
    if not 0 <= group <= 0xFFFF:
        raise WireError("group id out of u16 range: %r" % (group,))
    if not 1 <= len(share) <= MAX_SHARE_BYTES:
        raise WireError("key share length %d out of range 1..%d"
                        % (len(share), MAX_SHARE_BYTES))
    return (group.to_bytes(2, "big")
            + len(share).to_bytes(2, "big") + bytes(share))


def _read_share(reader):
    group = reader.u16("key share group")
    length = reader.u16("key share length")
    if not 1 <= length <= MAX_SHARE_BYTES:
        raise WireError("key share length %d out of range 1..%d"
                        % (length, MAX_SHARE_BYTES))
    return group, reader.take(length, "key share")


def _check_random(value, what):
    if len(value) != RANDOM_BYTES:
        raise WireError("%s must be %d bytes, got %d"
                        % (what, RANDOM_BYTES, len(value)))


# --------------------------------------------------------------------------
# ClientHello
#
# body := versions || groups || client_random || key_shares
#   versions:   u8 count, count * u16
#   groups:     u8 count, count * u16
#   client_random: 32 bytes
#   key_shares: u8 count, count * (u16 group, u16 length, share bytes)
# --------------------------------------------------------------------------


def encode_client_hello(hello):
    _check_random(hello.client_random, "client_random")
    body = bytearray()
    body += _u16_list_bytes(hello.versions, "versions")
    body += _u16_list_bytes(hello.groups, "groups")
    body += hello.client_random
    shares = list(hello.key_shares.items())
    if not 1 <= len(shares) <= MAX_LIST_ENTRIES:
        raise WireError("key share count %d out of range 1..%d"
                        % (len(shares), MAX_LIST_ENTRIES))
    body.append(len(shares))
    for group, share in shares:
        body += _share_bytes(group, share)
    return encode_frame(MSG_CLIENT_HELLO, bytes(body))


def decode_client_hello(frame):
    msg_type, body = decode_frame(frame)
    if msg_type != MSG_CLIENT_HELLO:
        raise WireError("expected ClientHello, got type 0x%02x" % msg_type)
    reader = _Reader(body)
    versions = _read_u16_list(reader, "versions")
    groups = _read_u16_list(reader, "groups")
    client_random = reader.take(RANDOM_BYTES, "client_random")
    share_count = reader.u8("key share count")
    if not 1 <= share_count <= MAX_LIST_ENTRIES:
        raise WireError("key share count %d out of range 1..%d"
                        % (share_count, MAX_LIST_ENTRIES))
    key_shares = {}
    for _ in range(share_count):
        group, share = _read_share(reader)
        if group in key_shares:
            raise WireError("duplicate key share for group 0x%04x" % group)
        key_shares[group] = share
    reader.done("ClientHello")
    return ClientHello(versions=versions, groups=groups,
                       client_random=client_random, key_shares=key_shares)


# --------------------------------------------------------------------------
# ServerHello
#
# body := chosen_version(u16) || chosen_group(u16) || server_random(32)
#         || key_share(u16 group, u16 length, share bytes)
# --------------------------------------------------------------------------


def encode_server_hello(hello):
    _check_random(hello.server_random, "server_random")
    body = bytearray()
    body += hello.chosen_version.to_bytes(2, "big")
    body += hello.chosen_group.to_bytes(2, "big")
    body += hello.server_random
    body += _share_bytes(hello.key_share_group, hello.key_share)
    return encode_frame(MSG_SERVER_HELLO, bytes(body))


def decode_server_hello(frame):
    msg_type, body = decode_frame(frame)
    if msg_type != MSG_SERVER_HELLO:
        raise WireError("expected ServerHello, got type 0x%02x" % msg_type)
    reader = _Reader(body)
    chosen_version = reader.u16("chosen version")
    chosen_group = reader.u16("chosen group")
    server_random = reader.take(RANDOM_BYTES, "server_random")
    share_group, share = _read_share(reader)
    reader.done("ServerHello")
    return ServerHello(chosen_version=chosen_version,
                       chosen_group=chosen_group,
                       server_random=server_random,
                       key_share_group=share_group,
                       key_share=share)


# --------------------------------------------------------------------------
# Finished / ApplicationData
# --------------------------------------------------------------------------


def encode_finished(finished):
    if len(finished.verify_data) != FINISHED_BYTES:
        raise WireError("verify_data must be %d bytes, got %d"
                        % (FINISHED_BYTES, len(finished.verify_data)))
    return encode_frame(MSG_FINISHED, finished.verify_data)


def decode_finished(frame):
    msg_type, body = decode_frame(frame)
    if msg_type != MSG_FINISHED:
        raise WireError("expected Finished, got type 0x%02x" % msg_type)
    if len(body) != FINISHED_BYTES:
        raise WireError("Finished body must be %d bytes, got %d"
                        % (FINISHED_BYTES, len(body)))
    return Finished(verify_data=body)


def encode_application_data(app_data):
    if len(app_data.data) < 1:
        raise WireError("application data record must not be empty")
    return encode_frame(MSG_APPLICATION_DATA, app_data.data)


def decode_application_data(frame):
    msg_type, body = decode_frame(frame)
    if msg_type != MSG_APPLICATION_DATA:
        raise WireError("expected ApplicationData, got type 0x%02x" % msg_type)
    if len(body) < 1:
        raise WireError("application data record must not be empty")
    return ApplicationData(data=body)
