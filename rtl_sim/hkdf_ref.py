#!/usr/bin/env python3
"""
hkdf_ref.py -- reference for pilot_hkdf, built on Python's hmac/hashlib only.

Self-check first: RFC 5869 test case 1 (HKDF-SHA256) must reproduce.
Then writes vectors, one per line (all hex, byte 0 first):
    <srv> <ikm> <salt> <q_sw> <q_i> <enc_key_16B> <mac_key_32B>
Usage: python3 hkdf_ref.py [N] > hkdf_vectors.txt      (default N = 40)
"""
import hashlib, hmac, random, sys

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, length):
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:length]

# RFC 5869, A.1
_ikm = bytes.fromhex("0b" * 22); _salt = bytes.fromhex("000102030405060708090a0b0c")
_info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
assert hkdf_expand(hkdf_extract(_salt, _ikm), _info, 42).hex() == (
    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    "34007208d5b887185865"), "RFC 5869 A.1 mismatch"

def derive(srv, ikm, salt, q_sw, q_i):
    prk = hkdf_extract(salt, ikm)
    d = b"%d" % srv
    enc = hkdf_expand(prk, b"pilot-bmt-enc-s" + d + q_sw + q_i, 16)
    mac = hkdf_expand(prk, b"pilot-req-mac-s" + d + q_sw + q_i, 32)
    return enc, mac

def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 40
    rng = random.Random(0x4bdf)
    special = [bytes(31) + b"\x01", b"\xff" * 32]          # edge-case ikm/salt
    for k in range(n):
        srv = k & 1
        ikm  = special[k] if k < 2 else rng.randbytes(32)
        salt = special[1 - k] if k < 2 else rng.randbytes(32)
        q_sw, q_i = rng.randbytes(32), rng.randbytes(32)
        enc, mac = derive(srv, ikm, salt, q_sw, q_i)
        print(srv, *(x.hex() for x in (ikm, salt, q_sw, q_i, enc, mac)))
    print(f"# {n} vectors, RFC 5869 A.1 self-check passed", file=sys.stderr)

if __name__ == "__main__":
    main()
