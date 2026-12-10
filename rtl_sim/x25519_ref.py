#!/usr/bin/env python3
"""
x25519_ref.py -- reference model and vector generator for pilot_x25519.

Pure-Python X25519 written from RFC 7748 (decodeScalar25519, decodeUCoordinate,
Montgomery ladder of section 5, inversion by x^(p-2)). It is checked on start
against:
  - RFC 7748 section 5.2 test vectors 1 and 2, and the 1-iteration test
  - RFC 7748 section 6.1 Diffie-Hellman example (Alice/Bob)
  - OpenSSL via the `cryptography` package, on every generated vector
    (skipped with a warning if the package is missing)

Output, one vector per line, all hex, byte 0 first (RFC byte order):
    <scalar_32B> <u_32B> <result_32B>
The RTL ports use the same byte order: byte 0 of each string is bits [255:248].

Usage: python3 x25519_ref.py [N] > x25519_vectors.txt   (N random, default 8)
"""
import random, sys

P = 2**255 - 19
A24 = 121665


def decode_scalar(k: bytes) -> int:
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def decode_u(u: bytes) -> int:
    b = bytearray(u)
    b[31] &= 127                      # mask the top bit (RFC 7748 section 5)
    return int.from_bytes(b, "little") % P   # non-canonical values accepted


def encode_u(x: int) -> bytes:
    return (x % P).to_bytes(32, "little")


def ladder(k: int, u: int) -> int:
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % P
        AA = A * A % P
        B = (x2 - z2) % P
        BB = B * B % P
        E = (AA - BB) % P
        C = (x3 + z3) % P
        D = (x3 - z3) % P
        DA = D * A % P
        CB = C * B % P
        x3 = (DA + CB) ** 2 % P
        z3 = x1 * (DA - CB) ** 2 % P
        x2 = AA * BB % P
        z2 = E * (AA + A24 * E) % P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return x2 * pow(z2, P - 2, P) % P


def x25519(k: bytes, u: bytes) -> bytes:
    return encode_u(ladder(decode_scalar(k), decode_u(u)))


def _h(s):
    return bytes.fromhex(s)


def self_check():
    # RFC 7748 5.2
    assert x25519(_h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                  _h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")).hex() == \
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    assert x25519(_h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
                  _h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493")).hex() == \
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    # 1-iteration test (k = u = 9)
    nine = (9).to_bytes(32, "little")
    assert x25519(nine, nine).hex() == \
        "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
    # RFC 7748 6.1
    a_priv = _h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    b_priv = _h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
    a_pub, b_pub = x25519(a_priv, nine), x25519(b_priv, nine)
    assert a_pub.hex() == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    assert b_pub.hex() == "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    shared = "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    assert x25519(a_priv, b_pub).hex() == shared and x25519(b_priv, a_pub).hex() == shared


def openssl_check(k, u, r):
    try:
        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PrivateKey, X25519PublicKey)
    except ImportError:
        return None
    try:
        got = X25519PrivateKey.from_private_bytes(k).exchange(
            X25519PublicKey.from_public_bytes(u))
    except ValueError:
        return None       # OpenSSL refuses an all-zero result (low-order u)
    assert got == r, "reference disagrees with OpenSSL"
    return True


def vectors(n):
    nine = (9).to_bytes(32, "little")
    fixed = [
        ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
         "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
        ("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
         "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
        ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
         nine.hex()),
    ]
    for k, u in fixed:
        yield _h(k), _h(u)
    rng = random.Random(0x25519)
    # edge cases for the u input: top bit set (must be masked), non-canonical
    # values p..2^255-1 (must be reduced), u = 0 (result 0)
    yield rng.randbytes(32), (P + 5).to_bytes(32, "little")
    yield rng.randbytes(32), ((1 << 255) | 9).to_bytes(32, "little")
    yield rng.randbytes(32), (2**255 - 1).to_bytes(32, "little")
    yield rng.randbytes(32), bytes(32)
    for _ in range(n):
        yield rng.randbytes(32), rng.randbytes(32)


def main():
    self_check()
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 8
    checked = 0
    for k, u in vectors(n):
        r = x25519(k, u)
        if openssl_check(k, u, r):
            checked += 1
        print(k.hex(), u.hex(), r.hex())
    print(f"# RFC 7748 self-check passed; {checked} vectors also matched OpenSSL",
          file=sys.stderr)


if __name__ == "__main__":
    main()
