"""Checking an Ed25519 signature, in plain Python, straight after RFC 8032.

Only checking: nothing secret is ever here, so how long a step takes tells
nobody anything. It is strict where the RFC leaves a choice. A signature is
good only if its second half is below the group order, the key is written in
the one way the RFC writes a point, and the first half is byte for byte what
the equation gives back. So no second signature can be made from a good one,
and a key of small order, which would sign anything, is no key.

tools/sign_patterns.py uses the same arithmetic for signing. The program does
not hold that part.

Why not a library: Python has OpenSSL but does not offer its signatures, and
a package for them would be compiled code of others in a program that runs
with administrator rights. tests/test_ed25519_openssl.py compares the two.
"""
from __future__ import annotations

import hashlib

P = 2**255 - 19
ORDER = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, P - 2, P) % P
_ROOT_OF_MINUS_ONE = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]       # extended coordinates: x = X/Z, y = Y/Z, x*y = T/Z

_BASE_Y = 4 * pow(5, P - 2, P) % P
NOTHING: Point = (0, 1, 1, 0)


def add(a: Point, b: Point) -> Point:
    """RFC 8032, 5.1.4."""
    first = (a[1] - a[0]) * (b[1] - b[0]) % P
    second = (a[1] + a[0]) * (b[1] + b[0]) % P
    third = 2 * a[3] * b[3] * _D % P
    fourth = 2 * a[2] * b[2] % P
    e, f, g, h = second - first, fourth - third, fourth + third, second + first
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(n: int, point: Point) -> Point:
    found = NOTHING
    while n > 0:
        if n & 1:
            found = add(found, point)
        point = add(point, point)
        n >>= 1
    return found


def _x_of(y: int, odd: int) -> int | None:
    """RFC 8032, 5.1.3. None where there is no such point, or it is written in a second way."""
    square = (y * y - 1) * pow(_D * y * y + 1, P - 2, P) % P
    if square == 0:
        return None if odd else 0
    x = pow(square, (P + 3) // 8, P)
    if (x * x - square) % P != 0:
        x = x * _ROOT_OF_MINUS_ONE % P
    if (x * x - square) % P != 0:
        return None
    return P - x if x & 1 != odd else x


def read(text: bytes) -> Point | None:
    """The point that 32 bytes name, or None."""
    if len(text) != 32:
        return None
    y = int.from_bytes(text, "little")
    odd, y = y >> 255, y & ((1 << 255) - 1)
    if y >= P:
        return None
    x = _x_of(y, odd)
    return None if x is None else (x, y, 1, x * y % P)


def written(point: Point) -> bytes:
    inverse = pow(point[2], P - 2, P)
    x, y = point[0] * inverse % P, point[1] * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


_base_x = _x_of(_BASE_Y, 0)
assert _base_x is not None  # noqa: S101 - arithmetic on constants, not a check of anything given
BASE: Point = (_base_x, _BASE_Y, 1, _base_x * _BASE_Y % P)


def good_key(key: bytes) -> bool:
    """Is this a public key that can be used: a point, and not one of the eight that sign everything?"""
    point = read(key)
    return point is not None and written(times(8, point)) != written(NOTHING)


def verify(key: bytes, message: bytes, signature: bytes) -> bool:
    """Did the holder of the secret half of `key` sign exactly these bytes? Never raises."""
    if not (isinstance(key, bytes) and isinstance(message, bytes) and isinstance(signature, bytes)):
        return False
    if len(signature) != 64 or not good_key(key):
        return False
    point = read(key)
    s = int.from_bytes(signature[32:], "little")
    if point is None or s >= ORDER:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % ORDER
    minus = (P - point[0], point[1], point[2], P - point[3])
    return written(add(times(s, BASE), times(k, minus))) == signature[:32]
