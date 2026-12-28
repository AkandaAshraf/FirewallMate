"""Our Ed25519 against OpenSSL's, in both directions, with good signatures and with every kind of bad one.

ztmon/ed25519.py checks what decides about a pattern database, and it is our own code. OpenSSL is not ours, and Python
brings it along: its library is loaded here directly, because Python's ssl module does not offer its signatures. So
nothing has to be installed for this, and the program itself does not depend on it.
"""
import ctypes
import ctypes.util
import hashlib
import os
import random
import sys
from pathlib import Path

import pytest
from pretend_patterns import tool

from ztmon import ed25519

ED25519 = 1087              # OpenSSL's number for it (NID_ED25519)
P, ORDER = ed25519.P, ed25519.ORDER
VOID, TEXT, SIZE = ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t


class OpenSsl:
    def __init__(self) -> None:
        if os.name == "nt":
            there = sorted((Path(sys.base_prefix) / "DLLs").glob("libcrypto*.dll"))
            assert there, "Python's own OpenSSL is not where it always was"
            name = str(there[0])
        else:
            name = ctypes.util.find_library("crypto") or pytest.skip("no OpenSSL on this PC")
        self.lib = ctypes.CDLL(name)
        for call, gives, *takes in (
                ("EVP_PKEY_new_raw_private_key", VOID, ctypes.c_int, VOID, TEXT, SIZE),
                ("EVP_PKEY_new_raw_public_key", VOID, ctypes.c_int, VOID, TEXT, SIZE),
                ("EVP_PKEY_get_raw_public_key", ctypes.c_int, VOID, TEXT, ctypes.POINTER(SIZE)),
                ("EVP_PKEY_free", None, VOID), ("EVP_MD_CTX_new", VOID), ("EVP_MD_CTX_free", None, VOID),
                ("EVP_DigestSignInit", ctypes.c_int, VOID, VOID, VOID, VOID, VOID),
                ("EVP_DigestSign", ctypes.c_int, VOID, TEXT, ctypes.POINTER(SIZE), TEXT, SIZE),
                ("EVP_DigestVerifyInit", ctypes.c_int, VOID, VOID, VOID, VOID, VOID),
                ("EVP_DigestVerify", ctypes.c_int, VOID, TEXT, SIZE, TEXT, SIZE), ("ERR_clear_error", None)):
            function = getattr(self.lib, call)
            function.restype, function.argtypes = gives, takes

    def public_of(self, seed: bytes) -> bytes:
        key = self.lib.EVP_PKEY_new_raw_private_key(ED25519, None, seed, len(seed))
        out, size = ctypes.create_string_buffer(32), SIZE(32)
        try:
            assert key and self.lib.EVP_PKEY_get_raw_public_key(key, out, ctypes.byref(size)) == 1 and size.value == 32
            return out.raw
        finally:
            self.lib.EVP_PKEY_free(key)

    def sign(self, seed: bytes, message: bytes) -> bytes:
        key, going = self.lib.EVP_PKEY_new_raw_private_key(ED25519, None, seed, len(seed)), self.lib.EVP_MD_CTX_new()
        out, size = ctypes.create_string_buffer(64), SIZE(64)
        try:
            assert key and self.lib.EVP_DigestSignInit(going, None, None, None, key) == 1
            assert self.lib.EVP_DigestSign(going, out, ctypes.byref(size), message, len(message)) == 1
            assert size.value == 64
            return out.raw
        finally:
            self.lib.EVP_MD_CTX_free(going)
            self.lib.EVP_PKEY_free(key)

    def verify(self, public: bytes, message: bytes, signature: bytes) -> bool:
        key = self.lib.EVP_PKEY_new_raw_public_key(ED25519, None, public, len(public))
        if not key:
            self.lib.ERR_clear_error()
            return False
        going = self.lib.EVP_MD_CTX_new()
        try:
            assert self.lib.EVP_DigestVerifyInit(going, None, None, None, key) == 1
            return self.lib.EVP_DigestVerify(going, signature, len(signature), message, len(message)) == 1
        finally:
            self.lib.ERR_clear_error()
            self.lib.EVP_MD_CTX_free(going)
            self.lib.EVP_PKEY_free(key)


@pytest.fixture(scope="module")
def openssl():
    return OpenSsl()


@pytest.fixture
def chance():
    """The same numbers in every run, so that a failure can be repeated."""
    return random.Random(8032)          # noqa: S311 - nothing here is secret


def little(number: int) -> bytes:
    return number.to_bytes(32, "little")


def small_points() -> list[ed25519.Point]:
    """The eight points of small order: one of order 8, found by taking the large part out of any point, and what
    comes of adding it to itself."""
    for y in range(2, 100):
        point = ed25519.read(little(y))
        if point is None:
            continue
        one = ed25519.times(ORDER, point)
        if ed25519.written(ed25519.times(4, one)) != ed25519.written(ed25519.NOTHING):
            return [ed25519.times(n, one) for n in range(8)]
    raise AssertionError("no point of order 8 found")


def second_ways(point: ed25519.Point) -> list[bytes]:
    """Every way to write this point in 32 bytes that is not the one of the RFC."""
    right = ed25519.written(point)
    number = int.from_bytes(right, "little")
    y, odd = number & ((1 << 255) - 1), number >> 255
    ways = [little(high | sign << 255) for high in (y, y + P) if high < 2**255 for sign in (0, 1)
            if sign == odd or right in (little(1), little(P - 1))]      # x = 0 has no sign, so both would be read
    return [way for way in ways if way != right]


def same_answer(openssl, key: bytes, message: bytes, signature: bytes) -> bool:
    """What we take, OpenSSL takes. What only OpenSSL takes has a key that we refuse on purpose."""
    ours, theirs = ed25519.verify(key, message, signature), openssl.verify(key, message, signature)
    if ours != theirs:
        assert theirs and not ours, ("we take what OpenSSL refuses", key.hex(), message.hex(), signature.hex())
        assert not ed25519.good_key(key), ("OpenSSL takes it and the key is good", key.hex(), signature.hex())
    return ours


# --------------------------------------------------------------------------- good ones, in both directions
def test_what_one_signs_the_other_takes(openssl, chance):
    for n in range(120):
        size = chance.choice((0, 1, 31, 32, 63, 64, 111, 112, 128, 999))
        seed, message = chance.randbytes(32), chance.randbytes(size)
        public = tool.public_of(seed)
        made = tool.sign(seed, message)
        assert public == openssl.public_of(seed), n
        assert openssl.verify(public, message, made), n
        theirs = openssl.sign(seed, message)
        assert ed25519.verify(public, message, theirs), n
        assert made == theirs, n                            # there is only one right signature
        assert not same_answer(openssl, public, message + b"\0", made)


@pytest.mark.parametrize("seed", [bytes(32), b"\xff" * 32, bytes(31) + b"\x80", b"\x01" + bytes(31), b"\x07" * 32])
def test_seeds_at_the_edges(openssl, seed):
    assert tool.public_of(seed) == openssl.public_of(seed) and tool.sign(seed, b"x") == openssl.sign(seed, b"x")


def test_a_pattern_file_as_the_tool_signs_it(openssl):
    """The very bytes that a PC checks, with the line in front that says what the signature is for."""
    from pretend_patterns import WORKING

    from ztmon import patterns
    payload = b'{"what": "a database"}'
    head, body = tool.signed_file(WORKING, "", payload).split(payload)[0], payload
    made = next(bytes.fromhex(word.decode()) for word in head.split() if len(word) == 128)
    assert openssl.verify(tool.public_of(WORKING), patterns.SIGNED_AS + body, made)


# --------------------------------------------------------------------------- bad ones
def test_every_single_changed_bit(openssl):
    seed, message = b"\x07" * 32, b"the bytes that were signed"
    public, made = tool.public_of(seed), tool.sign(seed, message)
    assert same_answer(openssl, public, message, made)
    for bit in range(512):
        changed = bytearray(made)
        changed[bit // 8] ^= 1 << bit % 8
        assert not same_answer(openssl, public, message, bytes(changed)), bit
    for bit in range(256):
        changed = bytearray(public)
        changed[bit // 8] ^= 1 << bit % 8
        assert not same_answer(openssl, bytes(changed), message, made), bit


def test_a_second_half_that_is_too_large(openssl):
    seed, message = b"\x07" * 32, b"x"
    public, made = tool.public_of(seed), tool.sign(seed, message)
    s = int.from_bytes(made[32:], "little")
    twins = [s + n * ORDER for n in range(1, 16) if s + n * ORDER < 2**256]
    assert len(twins) >= 14
    for wrong in (*twins, 0, ORDER - 1, ORDER, ORDER + 1, 2**252, 2**253, 2**255 - 1, 2**256 - 1, (s + 1) % ORDER):
        assert not same_answer(openssl, public, message, made[:32] + little(wrong)), wrong


@pytest.mark.parametrize("size", [0, 1, 32, 63, 65, 96, 128])
def test_a_signature_or_a_key_of_another_length(openssl, size):
    seed, message = b"\x07" * 32, b"x"
    public, made = tool.public_of(seed), tool.sign(seed, message)
    for longer in (made * 2, made + bytes(64)):             # with zeros behind it the number stays the same
        assert not same_answer(openssl, public, message, longer[:size])
    if size != 32:
        assert not same_answer(openssl, (public * 4)[:size], message, made)


def test_there_are_eight_points_of_small_order_and_none_is_a_key(openssl):
    points = small_points()
    assert len({ed25519.written(p) for p in points}) == 8
    ways = [w for p in points for w in (ed25519.written(p), *second_ways(p))]
    assert len(ways) == len(set(ways)) == 14                # as counted in the literature on this signature
    taken = 0
    for key in ways:
        assert not ed25519.good_key(key)
        for first in ways:
            for s in (0, 1):
                for message in (b"a", b"b", b"c", b"d"):
                    assert not same_answer(openssl, key, message, first + little(s))
                    taken += openssl.verify(key, message, first + little(s))
    assert taken                # it does matter: a check without this takes some of them, for a key that nobody holds


def test_a_first_half_written_in_a_second_way(openssl, chance):
    """The equation holds for the point, and it is not the way the RFC writes it."""
    seed = b"\x07" * 32
    number, _ = tool._secret_number(seed)
    public = tool.public_of(seed)
    right = wrong = 0
    for point in small_points():
        for first in (ed25519.written(point), *second_ways(point)):
            for _ in range(12):
                message = chance.randbytes(8)
                k = int.from_bytes(hashlib.sha512(first + public + message).digest(), "little") % ORDER
                taken = same_answer(openssl, public, message, first + little(k * number % ORDER))
                right, wrong = right + taken, wrong + (not taken)
                assert taken == (first == little(1))        # s*B - k*A is "nothing", and only that is written there
    assert right == 12 and wrong == 13 * 12


def test_a_key_with_a_small_part_in_it(openssl, chance):
    """Such a key can be made by whoever holds the secret half. The RFC lets two kinds of check answer differently
    here, one of which multiplies all by 8. Ours has to answer as OpenSSL does."""
    seed = b"\x07" * 32
    number, prefix = tool._secret_number(seed)
    answers = []
    for small in small_points()[1:]:
        key = ed25519.written(ed25519.add(ed25519.times(number, ed25519.BASE), small))
        assert ed25519.good_key(key)
        for _ in range(24):
            message = chance.randbytes(8)
            r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ORDER
            for extra in (ed25519.NOTHING, small):
                first = ed25519.written(ed25519.add(ed25519.times(r, ed25519.BASE), extra))
                k = int.from_bytes(hashlib.sha512(first + key + message).digest(), "little") % ORDER
                signature = first + little((r + k * number) % ORDER)
                assert ed25519.verify(key, message, signature) == openssl.verify(key, message, signature)
                answers.append(ed25519.verify(key, message, signature))
    assert True in answers and False in answers


def test_which_bytes_are_a_key_at_all(openssl, chance):
    """32 bytes by chance name a point half of the time. A signature that holds for "nothing" holds for none of them."""
    good = 0
    for _ in range(300):
        key = chance.randbytes(32)
        good += ed25519.good_key(key)
        assert not same_answer(openssl, key, b"x", little(1) + bytes(32))
    assert 100 < good < 200
    for y in (*range(20), *range(P - 20, 2**255)):          # from P on, the same points in a second way
        for odd in (0, 1):
            key = little(y | odd << 255)
            assert not (y >= P and ed25519.good_key(key))
            assert not same_answer(openssl, key, b"x", little(1) + bytes(32))
