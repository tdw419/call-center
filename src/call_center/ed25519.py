"""Pure-Python Ed25519 (RFC 8032) sign/verify — no external dependencies.

r4 (Blueprint §2 Trust/Reputation, §6 Mandatory Registration): the device
challenge flow binds a client keypair to ``public_users`` via proof-of-possession
over a server-issued single-use nonce. The lane freezes dependency pins
(.factory/queue_state.json rule [3]) and ``cryptography`` is not installed, so
the curve primitives live here as a compact, dependency-free implementation.

Verification is strict: s must be canonically reduced and points must be on
curve. Invalid encodings raise ValueError (callers treat that as failure).
"""

from __future__ import annotations

import hashlib

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = ((y * y - 1) * _inv(_D * y * y + 1)) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _SQRT_M1) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * _inv(5)) % _P
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, (_BX * _BY) % _P)
_IDENTITY = (0, 1, 1, 0)


def _edwards_add(P, Q):
    """Unified extended-coordinate addition for a=-1 twisted Edwards."""
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    dd = (2 * z1 * z2) % _P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _isoncurve(P) -> bool:
    x, y, z, t = P
    return (
        z % _P != 0
        and (x * y) % _P == (z * t) % _P
        and (y * y - x * x - z * z - _D * t * t) % _P == 0
    )


def _scalarmult(P, e: int):
    Q = _IDENTITY
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, P)
        P = _edwards_add(P, P)
        e >>= 1
    return Q


def _encodepoint(P) -> bytes:
    x, y, z, _t = P
    zi = _inv(z)
    x = (x * zi) % _P
    y = (y * zi) % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("point encoding must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    x = _xrecover(y)
    if x & 1 != sign:
        x = _P - x
    P = (x, y, 1, (x * y) % _P)
    if not _isoncurve(P):
        raise ValueError("point not on curve")
    return P


def _scalar_from_seed(seed: bytes) -> int:
    h = hashlib.sha512(seed).digest()
    a = 1 << 254
    for i in range(3, 253):
        if (h[i // 8] >> (i % 8)) & 1:
            a |= 1 << i
    return a


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive the 32-byte Ed25519 public key from a 32-byte seed."""
    if len(seed) < 1:
        raise ValueError("seed must be non-empty")
    a = _scalar_from_seed(seed)
    return _encodepoint(_scalarmult(_B, a))


def ed25519_sign(message: bytes, seed: bytes) -> bytes:
    """Sign ``message`` with the Ed25519 key derived from ``seed`` (64-byte sig)."""
    if len(seed) < 1:
        raise ValueError("seed must be non-empty")
    h = hashlib.sha512(seed).digest()
    a = _scalar_from_seed(seed)
    pk = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % _L
    r_enc = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + int.to_bytes(s, 32, "little")


def ed25519_verify(message: bytes, public_key: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature. Returns False on any malformed input."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a = _decodepoint(public_key)
        r = _decodepoint(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        k = int.from_bytes(
            hashlib.sha512(signature[:32] + public_key + message).digest(), "little"
        ) % _L
        left = _scalarmult(_B, s)
        right = _edwards_add(r, _scalarmult(a, k))
        return _encodepoint(left) == _encodepoint(right)
    except (ValueError, ZeroDivisionError):
        return False
