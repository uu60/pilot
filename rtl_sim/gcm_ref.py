#!/usr/bin/env python3
"""gcm_ref.py -- AES-128-GCM decryption in plain Python (no packages), for
checking the switch's encrypted triples. FIPS-197 AES + NIST SP 800-38D GCM.
Self-checks against the GCM spec's test case 2 and 4 (AES-128) on import."""

SBOX = bytes.fromhex(
 "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
 "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
 "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
 "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
 "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
 "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
 "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
 "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")

def _xt(a):
    a <<= 1
    return (a ^ 0x11b) if a & 0x100 else a

def _expand(key):
    w = [list(key[i:i+4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i-1])
        if i % 4 == 0:
            t = [SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = _xt(rcon)
        w.append([x ^ y for x, y in zip(w[i-4], t)])
    return [sum(w[4*r:4*r+4], []) for r in range(11)]

def aes128(key, block):
    rk = _expand(key)
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4*(i % 4)) % 16] for i in range(16)]          # ShiftRows
        if r != 10:
            m = []
            for c in range(4):
                a = s[4*c:4*c+4]
                m += [_xt(a[0]) ^ _xt(a[1]) ^ a[1] ^ a[2] ^ a[3],
                      a[0] ^ _xt(a[1]) ^ _xt(a[2]) ^ a[2] ^ a[3],
                      a[0] ^ a[1] ^ _xt(a[2]) ^ _xt(a[3]) ^ a[3],
                      _xt(a[0]) ^ a[0] ^ a[1] ^ a[2] ^ _xt(a[3])]
            s = m
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)

def _gmul(x, y):
    R = 0xE1 << 120
    z, v = 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ R if v & 1 else v >> 1
    return z

def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gmul(y ^ int.from_bytes(data[i:i+16].ljust(16, b"\0"), "big"), h)
    return y

def gcm_decrypt(key, iv, ct, tag, aad=b""):
    """returns plaintext, or None if the tag does not verify (96-bit IV)"""
    h = int.from_bytes(aes128(key, bytes(16)), "big")
    j0 = iv + b"\0\0\0\1"
    pad = lambda b: b + bytes((-len(b)) % 16)
    s = _ghash(h, pad(aad) + pad(ct) + (8*len(aad)).to_bytes(8, "big") + (8*len(ct)).to_bytes(8, "big"))
    if (s ^ int.from_bytes(aes128(key, j0), "big")).to_bytes(16, "big") != tag:
        return None
    out = b""
    for i in range(0, len(ct), 16):
        ctr = iv + (2 + i // 16).to_bytes(4, "big")
        out += bytes(a ^ b for a, b in zip(ct[i:i+16], aes128(key, ctr)))
    return out

# GCM spec (McGrew & Viega) test cases 2 and 4, AES-128
assert gcm_decrypt(bytes(16), bytes(12), bytes.fromhex("0388dace60b6a392f328c2b971b2fe78"),
                   bytes.fromhex("ab6e47d42cec13bdf53a67b21257bddf")) == bytes(16)
_K4 = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
_P4 = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
_C4 = bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                    "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091")
_A4 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
assert gcm_decrypt(_K4, bytes.fromhex("cafebabefacedbaddecaf888"), _C4,
                   bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47"), _A4) == _P4
